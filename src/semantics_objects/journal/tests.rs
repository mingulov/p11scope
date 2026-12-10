//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal.rs

/// Test-only authority drivers, shared with H9's production-minter
/// tests (`key_operation_tests`): real admissions, real wire records,
/// real attest/ingest/seal. Only the marked support items are
/// reachable; `#[test]` fns stay private. No production impact: the
/// module vanishes outside `cfg(test)`.
use super::*;
use crate::attach::capture::NativeDomainId;
use crate::discovery::caller_registry::ModuleKey;
use crate::discovery::caller_registry::instance_input::{
    AdmittedInstanceCall, CallEvidence, CallStanding, InstanceReason, admit_call_from_evidence,
};
use crate::discovery::instances::{
    CallFacts, EntryIp, EpochReading, InstanceId, InstanceRouter, MapRange, Route, RouterLimits,
    StableObservation,
};
use crate::fixture_guard::DieWithParent as _;
use crate::inventory_semantics::AttestedSubset;
use crate::semantic_capture::{Endpoint, RoutedCall};
use p11scope_ebpf_common::instance::STAMP_VALID;
use p11scope_ebpf_common::object_journal::decode_journal_record;
use p11scope_ebpf_common::object_wire::{
    OBJECT_ACTION_CREATE, OBJECT_LAYOUT_LP64, publish_object_descriptors, verify_object_descriptors,
};
use p11scope_ebpf_common::{Event, ImageIdentity, InstanceStamp, MAX_DESCRIPTORS};

pub(crate) const COOKIE: u64 = 71;
pub(crate) const EXEC: u64 = 0;
const PID_TGID: u64 = 0xAAAA_BBBB_CCCC_DDDD;
pub(crate) const SESSION: u64 = 0x5050_5050_5050_5050;
pub(crate) const SLOT_ID: u64 = 0x6060_6060_6060_6060;
pub(crate) const FLAGS: u64 = 0x7070_7070_7070_7070;
pub(crate) const ENTRY_NS: u64 = 0x3030_3030_3030_3030;
const ENTRY_IP: u64 = 0x4040_4040_4040_4040;

/// Round r4 (B1/N3): the stop split as a decision table. Each row
/// flips exactly one predicate off the healthy baseline and pins
/// the outcome; flipping any mapping arm back must fail its row.
/// Frame twins pin the wiring for the scriptable predicates; the
/// unscriptable frame-bound rows live only here.
#[test]
fn stop_split_decision_table() {
    use StopOriginalOutcome as O;
    fn staged(admission: u64) -> StopStagedAdmission {
        StopStagedAdmission {
            admission,
            shape_ok: true,
            ledger_ok: true,
            fingerprint_ok: true,
        }
    }
    fn healthy_end() -> StopOriginalEvidence {
        StopOriginalEvidence {
            my_claims: 1,
            claiming_keys: 1,
            staged: vec![staged(3)],
            end_present: true,
            image_ok: true,
            owner_marked: false,
            abandon: false,
            corroborated: false,
            raw_present: true,
            begin_past_frontier: false,
            end_past_frontier: false,
            end_agrees: true,
            ts_ok: true,
            floors_ok: true,
            origin_ok: true,
            bounds_ok: true,
            key_live: true,
            me_bound: true,
            bound_total: 1,
        }
    }
    fn healthy_endless() -> StopOriginalEvidence {
        StopOriginalEvidence {
            end_present: false,
            ..healthy_end()
        }
    }
    fn loss_one(expect_ambiguous: bool) -> Result<O, ()> {
        Ok(O::Loss {
            admissions: vec![3],
            ambiguous: expect_ambiguous,
        })
    }
    struct Row {
        name: &'static str,
        evidence: StopOriginalEvidence,
        expect: Result<O, ()>,
    }
    // Baselines first: healthy entries verify or lose uniformly.
    assert_eq!(
        JournalAdapter::decide_stop_original(&healthy_end()),
        Ok(O::Complete(3)),
        "baseline: healthy END entry replays",
    );
    assert_eq!(
        JournalAdapter::decide_stop_original(&healthy_endless()),
        loss_one(false),
        "baseline: healthy END-less entry is uniform loss",
    );
    let rows: Vec<Row> = vec![
        // Unclaimed arm (B2): no claims at all.
        Row {
            name: "unclaimed_end",
            evidence: {
                let mut ev = healthy_end();
                ev.my_claims = 0;
                ev.claiming_keys = 0;
                ev.staged.clear();
                ev
            },
            expect: Ok(O::Outside),
        },
        Row {
            name: "unclaimed_attributed",
            evidence: {
                let mut ev = healthy_endless();
                ev.my_claims = 0;
                ev.claiming_keys = 0;
                ev.staged.clear();
                ev
            },
            expect: Ok(O::UnclaimedAttributed),
        },
        Row {
            name: "unclaimed_multi_bound",
            evidence: {
                let mut ev = healthy_endless();
                ev.my_claims = 0;
                ev.claiming_keys = 0;
                ev.staged.clear();
                ev.bound_total = 2;
                ev
            },
            expect: Ok(O::UnclaimedImage),
        },
        Row {
            name: "unclaimed_post_frontier",
            evidence: {
                let mut ev = healthy_endless();
                ev.my_claims = 0;
                ev.claiming_keys = 0;
                ev.staged.clear();
                ev.begin_past_frontier = true;
                ev
            },
            expect: Ok(O::UnclaimedImage),
        },
        Row {
            name: "unclaimed_dead_key",
            evidence: {
                let mut ev = healthy_endless();
                ev.my_claims = 0;
                ev.claiming_keys = 0;
                ev.staged.clear();
                ev.key_live = false;
                ev
            },
            expect: Ok(O::Outside),
        },
        Row {
            name: "unclaimed_dirty",
            evidence: {
                let mut ev = healthy_endless();
                ev.my_claims = 0;
                ev.claiming_keys = 0;
                ev.staged.clear();
                ev.abandon = true;
                ev
            },
            expect: Ok(O::Outside),
        },
        Row {
            name: "other_keys_only",
            evidence: {
                let mut ev = healthy_endless();
                ev.my_claims = 0;
                ev.claiming_keys = 2;
                ev.staged.clear();
                ev
            },
            expect: Ok(O::Outside),
        },
        // Stale arm: my claims, none staged.
        Row {
            name: "stale_release",
            evidence: {
                let mut ev = healthy_endless();
                ev.staged.clear();
                ev
            },
            expect: Ok(O::Stale),
        },
        Row {
            name: "stale_abandon_skips",
            evidence: {
                let mut ev = healthy_endless();
                ev.staged.clear();
                ev.abandon = true;
                ev
            },
            expect: Ok(O::Skip),
        },
        Row {
            name: "stale_dead_key_skips",
            evidence: {
                let mut ev = healthy_endless();
                ev.staged.clear();
                ev.key_live = false;
                ev
            },
            expect: Ok(O::Skip),
        },
        Row {
            name: "stale_multi_claim",
            evidence: {
                let mut ev = healthy_endless();
                ev.staged.clear();
                ev.my_claims = 2;
                ev
            },
            expect: Ok(O::Skip),
        },
        Row {
            name: "stale_two_keys",
            evidence: {
                let mut ev = healthy_endless();
                ev.staged.clear();
                ev.claiming_keys = 2;
                ev
            },
            expect: Ok(O::Skip),
        },
        // Binding refusals (all paths with my claims).
        Row {
            name: "image_refuses",
            evidence: {
                let mut ev = healthy_end();
                ev.image_ok = false;
                ev
            },
            expect: Err(()),
        },
        Row {
            name: "image_refuses_unstaged",
            evidence: {
                let mut ev = healthy_endless();
                ev.staged.clear();
                ev.image_ok = false;
                ev
            },
            expect: Err(()),
        },
        Row {
            name: "shape_refuses",
            evidence: {
                let mut ev = healthy_end();
                ev.staged[0].shape_ok = false;
                ev
            },
            expect: Err(()),
        },
        // Custody refusals (END path).
        Row {
            name: "ledger_refuses",
            evidence: {
                let mut ev = healthy_end();
                ev.staged[0].ledger_ok = false;
                ev
            },
            expect: Err(()),
        },
        Row {
            name: "fingerprint_refuses",
            evidence: {
                let mut ev = healthy_end();
                ev.staged[0].fingerprint_ok = false;
                ev
            },
            expect: Err(()),
        },
        Row {
            name: "floors_refuse",
            evidence: {
                let mut ev = healthy_end();
                ev.floors_ok = false;
                ev
            },
            expect: Err(()),
        },
        // Loss triggers (END path): one row per predicate.
        Row {
            name: "owner_marked_loses",
            evidence: {
                let mut ev = healthy_end();
                ev.owner_marked = true;
                ev
            },
            expect: loss_one(false),
        },
        Row {
            name: "begin_past_frontier_loses",
            evidence: {
                let mut ev = healthy_end();
                ev.begin_past_frontier = true;
                ev
            },
            expect: loss_one(false),
        },
        Row {
            name: "end_past_frontier_loses",
            evidence: {
                let mut ev = healthy_end();
                ev.end_past_frontier = true;
                ev
            },
            expect: loss_one(false),
        },
        Row {
            name: "abandon_loses",
            evidence: {
                let mut ev = healthy_end();
                ev.abandon = true;
                ev
            },
            expect: loss_one(false),
        },
        Row {
            name: "corroborated_loses",
            evidence: {
                let mut ev = healthy_end();
                ev.corroborated = true;
                ev
            },
            expect: loss_one(false),
        },
        Row {
            name: "raw_missing_loses",
            evidence: {
                let mut ev = healthy_end();
                ev.raw_present = false;
                ev
            },
            expect: loss_one(false),
        },
        Row {
            name: "origin_wrong_loses",
            evidence: {
                let mut ev = healthy_end();
                ev.origin_ok = false;
                ev
            },
            expect: loss_one(false),
        },
        Row {
            name: "end_disagree_loses",
            evidence: {
                let mut ev = healthy_end();
                ev.end_agrees = false;
                ev
            },
            expect: loss_one(false),
        },
        Row {
            name: "ts_wrong_loses",
            evidence: {
                let mut ev = healthy_end();
                ev.ts_ok = false;
                ev
            },
            expect: loss_one(false),
        },
        Row {
            name: "bounds_fail_loses",
            evidence: {
                let mut ev = healthy_end();
                ev.bounds_ok = false;
                ev
            },
            expect: loss_one(false),
        },
        // Ambiguity: several claims or keys lose counted (one
        // staged admission here; custody still refuses).
        Row {
            name: "multi_claim_loses",
            evidence: {
                let mut ev = healthy_end();
                ev.my_claims = 2;
                ev
            },
            expect: loss_one(true),
        },
        Row {
            name: "two_keys_lose",
            evidence: {
                let mut ev = healthy_end();
                ev.claiming_keys = 2;
                ev
            },
            expect: loss_one(true),
        },
        Row {
            name: "ambiguous_ledger_refuses",
            evidence: {
                let mut ev = healthy_end();
                ev.my_claims = 2;
                ev.staged[0].ledger_ok = false;
                ev
            },
            expect: Err(()),
        },
        // Custody wins over loss triggers when both break.
        Row {
            name: "custody_beats_trigger",
            evidence: {
                let mut ev = healthy_end();
                ev.staged[0].ledger_ok = false;
                ev.abandon = true;
                ev
            },
            expect: Err(()),
        },
        Row {
            name: "ambiguous_floors_refuse",
            evidence: {
                let mut ev = healthy_end();
                ev.my_claims = 2;
                ev.floors_ok = false;
                ev
            },
            expect: Err(()),
        },
        Row {
            name: "unclaimed_foreign_image",
            evidence: {
                let mut ev = healthy_endless();
                ev.my_claims = 0;
                ev.claiming_keys = 0;
                ev.staged.clear();
                ev.image_ok = false;
                ev
            },
            expect: Ok(O::Outside),
        },
        Row {
            name: "unclaimed_unbound",
            evidence: {
                let mut ev = healthy_endless();
                ev.my_claims = 0;
                ev.claiming_keys = 0;
                ev.staged.clear();
                ev.me_bound = false;
                ev
            },
            expect: Ok(O::Outside),
        },
        Row {
            name: "unclaimed_owner_marked",
            evidence: {
                let mut ev = healthy_endless();
                ev.my_claims = 0;
                ev.claiming_keys = 0;
                ev.staged.clear();
                ev.owner_marked = true;
                ev
            },
            expect: Ok(O::Outside),
        },
        // END-less uniform loss ignores linkage predicates.
        Row {
            name: "endless_abandon_loses",
            evidence: {
                let mut ev = healthy_endless();
                ev.abandon = true;
                ev
            },
            expect: loss_one(false),
        },
        Row {
            name: "endless_raw_missing_loses",
            evidence: {
                let mut ev = healthy_endless();
                ev.raw_present = false;
                ev
            },
            expect: loss_one(false),
        },
        Row {
            name: "endless_image_refuses",
            evidence: {
                let mut ev = healthy_endless();
                ev.image_ok = false;
                ev
            },
            expect: Err(()),
        },
        Row {
            name: "endless_shape_refuses",
            evidence: {
                let mut ev = healthy_endless();
                ev.staged[0].shape_ok = false;
                ev
            },
            expect: Err(()),
        },
    ];
    for row in &rows {
        assert_eq!(
            JournalAdapter::decide_stop_original(&row.evidence),
            row.expect,
            "decision row: {}",
            row.name,
        );
    }
    // Every row above names its mutand: flipping any single arm of
    // `decide_stop_original` must fail exactly its rows.
    assert_eq!(rows.len(), 40, "the table covers every predicate arm");
}

fn resource_audit(h3: H3DispositionEvidence) -> JournalAuditReceipt {
    JournalAuditReceipt {
        fault_before: 7,
        fault_after: 7,
        fault_error: None,
        malformed_delta: 0,
        discarded_delta: 0,
        counter_error: false,
        resource_refused: true,
        h3,
        h0_below: 8,
        closure_generation: 1,
        drain_domain: None,
    }
}

#[test]
fn object_journal_resource_audit_never_masks_actual_loss_or_exhaustion() {
    use crate::semantics_key_use::{SealFailureDisposition, disposition_of};
    let clean = || H3DispositionEvidence::Clean {
        staged_max: 7,
        pending_floor: None,
    };
    for resource_refused in [false, true] {
        for (h3, seal_epoch, expected) in [
            (clean(), Ok(8), JournalGap::FaultChanged),
            (
                clean(),
                Err(FaultReadError::Unreadable),
                JournalGap::FaultUnreadable,
            ),
            (
                clean(),
                Err(FaultReadError::Saturated),
                JournalGap::FaultSaturated,
            ),
            (
                H3DispositionEvidence::StagedLoss { barrier: 7 },
                Ok(7),
                JournalGap::H3Loss,
            ),
            (
                H3DispositionEvidence::Exhausted,
                Ok(7),
                JournalGap::H3Exhausted,
            ),
        ] {
            let mut audit = resource_audit(h3);
            audit.resource_refused = resource_refused;
            assert_eq!(audit.check(None, 0, 1, &seal_epoch), Err(expected));
            assert_eq!(
                disposition_of(expected),
                SealFailureDisposition::HistoryLoss
            );
        }
        for expected in [
            JournalGap::Malformed,
            JournalGap::Discarded,
            JournalGap::CounterUnprovable,
        ] {
            let mut audit = resource_audit(clean());
            audit.resource_refused = resource_refused;
            match expected {
                JournalGap::Malformed => audit.malformed_delta = 1,
                JournalGap::Discarded => audit.discarded_delta = 1,
                JournalGap::CounterUnprovable => audit.counter_error = true,
                _ => unreachable!(),
            }
            assert_eq!(audit.check(None, 0, 1, &Ok(7)), Err(expected));
            assert_eq!(
                disposition_of(expected),
                SealFailureDisposition::HistoryLoss
            );
        }
    }
}

#[test]
fn object_journal_resource_audit_fallback_requires_complete_h3() {
    use crate::semantics_key_use::{SealFailureDisposition, disposition_of};
    let clean = resource_audit(H3DispositionEvidence::Clean {
        staged_max: 7,
        pending_floor: None,
    });
    let reason = clean.check(None, 0, 1, &Ok(7)).unwrap_err();
    assert_eq!(reason, JournalGap::ResourceUnavailable);
    assert_eq!(disposition_of(reason), SealFailureDisposition::Fallback);
    for h3 in [
        H3DispositionEvidence::Clean {
            staged_max: 6,
            pending_floor: None,
        },
        H3DispositionEvidence::Clean {
            staged_max: 7,
            pending_floor: Some(7),
        },
    ] {
        let pending = resource_audit(h3);
        let reason = pending.check(None, 0, 1, &Ok(7)).unwrap_err();
        assert_eq!(reason, JournalGap::H3Pending);
        assert_eq!(disposition_of(reason), SealFailureDisposition::Retry);
    }
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

pub(crate) fn function_id(name: &str) -> u32 {
    crate::kinds::function_id(name).expect("catalog function")
}

/// Minimal valid BEGIN for any catalog function: VALUE session, absent
/// inputs, valid entry stamp, zero requested lists.
pub(crate) fn begin_bytes(thread: u64, sequence: u64, function: u32, flags: u8) -> [u8; 224] {
    begin_bytes_image(thread, sequence, function, flags, (COOKIE, EXEC))
}

/// Shaped BEGIN: the minimal record with explicit fingerprint
/// fields (session word, entry mechanism, capture vocabulary)
/// plus an optional input-0 word for key-use calls, for
/// admissions whose S1 shape varies. Shared with H9 tests.
#[allow(clippy::too_many_arguments)] // Fixture shaper: every record word explicit, no hidden defaults.
pub(crate) fn begin_bytes_shaped(
    thread: u64,
    sequence: u64,
    function: u32,
    flags: u8,
    image: (u64, u64),
    session: u64,
    mechanism: u64,
    capture: u32,
    input0: Option<(u64, u8)>,
    input1: Option<(u64, u8)>,
    call_flags: u64,
) -> [u8; 224] {
    let mut bytes = begin_bytes_image(thread, sequence, function, flags, image);
    put_u64(&mut bytes, 80, session);
    put_u64(&mut bytes, 112, mechanism);
    put_u32(&mut bytes, 120, capture);
    put_u64(&mut bytes, 208, call_flags);
    if let Some((word, status)) = input0 {
        put_u64(&mut bytes, 88, word);
        bytes[126] = status;
    }
    if let Some((word, status)) = input1 {
        put_u64(&mut bytes, 96, word);
        bytes[127] = status;
    }
    bytes
}

pub(crate) fn begin_bytes_image(
    thread: u64,
    sequence: u64,
    function: u32,
    flags: u8,
    image: (u64, u64),
) -> [u8; 224] {
    use p11scope_ebpf_common::object_journal::*;
    let mut bytes = [0u8; JOURNAL_BEGIN_BYTES];
    put_u16(&mut bytes, 0, JOURNAL_VERSION);
    put_u16(&mut bytes, 2, JOURNAL_BEGIN_BYTES as u16);
    bytes[4] = JOURNAL_KIND_BEGIN;
    bytes[5] = flags;
    put_u64(&mut bytes, 8, thread);
    put_u64(&mut bytes, 16, sequence);
    put_u64(&mut bytes, 24, invocation_pid(thread));
    put_u64(&mut bytes, 32, image.0);
    put_u64(&mut bytes, 40, image.1);
    put_u64(&mut bytes, 48, invocation_entry_ns(thread, sequence));
    put_u64(&mut bytes, 56, ENTRY_IP);
    put_u32(&mut bytes, 64, 7);
    put_u32(&mut bytes, 68, 8);
    put_u32(&mut bytes, 72, 9);
    put_u16(&mut bytes, 76, 3);
    put_u16(&mut bytes, 78, STAMP_VALID);
    put_u64(&mut bytes, 80, SESSION);
    put_u32(&mut bytes, 104, fixture_slot(function).unwrap_or(11));
    put_u32(&mut bytes, 108, function + 1);
    bytes[124] = OBJECT_LAYOUT_LP64;
    bytes[125] = 1;
    put_u64(&mut bytes, 200, SLOT_ID);
    put_u64(&mut bytes, 208, FLAGS);
    put_u32(&mut bytes, 216, 1);
    bytes
}

fn invocation_pid(thread: u64) -> u64 {
    PID_TGID + thread
}

fn invocation_entry_ns(thread: u64, sequence: u64) -> u64 {
    ENTRY_NS + thread * 1_000_000 + sequence * 1_000
}

fn fixture_slot(function: u32) -> Option<u32> {
    // Plan slots follow the original table traversal, not file-offset
    // order. Reconstruct the fixture's input recipe before admission;
    // admit_original_event independently checks the actual attested slot.
    let surfaces = [
        pkcs11_module::Surface::LegacyFunctionList {
            version: cryptoki_sys::CK_VERSION {
                major: 2,
                minor: 40,
            },
        },
        pkcs11_module::Surface::StandardInterface {
            version: cryptoki_sys::CK_VERSION { major: 3, minor: 2 },
        },
    ];
    let mut functions = Vec::new();
    for surface in surfaces {
        if let pkcs11_module::TableSet::Walk(spans) = pkcs11_module::tables_for(surface) {
            for name in spans
                .iter()
                .flat_map(|span| span.fields())
                .map(|field| field.name)
            {
                if ADMITTABLE_FUNCTIONS.contains(&name) && !functions.contains(&name) {
                    functions.push(name);
                }
            }
        }
    }
    functions
        .iter()
        .position(|name| function_id(name) == function)
        .map(|slot| slot as u32)
}

/// Minimal valid 608-byte completed payload matching `begin`: same
/// image, session, slot, mechanism, capture, slot identity, flags,
/// user type, entry address/stamp and requested lists.
fn payload_for(begin: &[u8; 224], rv: u64, ts_ns: u64) -> [u8; 608] {
    use p11scope_ebpf_common::event_type;
    let mut payload = [0u8; 608];
    // Existing algorithm cases specify the return offset relative
    // to ENTRY_NS; the paired wire input retains this BEGIN's own
    // START time, so the original Event reconstructs it exactly.
    let entry_ns = u64::from_le_bytes(begin[48..56].try_into().unwrap());
    let duration = ts_ns.checked_sub(ENTRY_NS).expect("fixture return offset");
    put_u64(&mut payload, 0, entry_ns + duration);
    put_u64(&mut payload, 8, duration);
    payload[16..24].copy_from_slice(&begin[24..32]);
    put_u64(&mut payload, 24, 0x3333_3333_3333_3333);
    payload[32..40].copy_from_slice(&begin[80..88]);
    payload[40..48].copy_from_slice(&begin[200..208]);
    payload[48..56].copy_from_slice(&begin[112..120]);
    payload[56..64].copy_from_slice(&begin[208..216]);
    put_u64(&mut payload, 64, rv);
    payload[104..108].copy_from_slice(&begin[104..108]);
    payload[112..116].copy_from_slice(&begin[216..220]);
    payload[280..284].copy_from_slice(&begin[120..124]);
    put_u32(&mut payload, 284, event_type::CALL);
    payload[288..304].copy_from_slice(&begin[32..48]);
    put_u64(&mut payload, 320, 1);
    payload[328..336].copy_from_slice(&begin[56..64]);
    payload[336..352].copy_from_slice(&begin[64..80]);
    payload[352..368].copy_from_slice(&begin[64..80]);
    payload
}

/// Minimal valid H7 tail for the BEGIN's function: the BEGIN's own
/// input words/statuses (they must agree), a VALUE result word for
/// creations, absent-zero lists.
fn tail_for(begin: &[u8; 224], action: u8) -> [u8; 240] {
    use p11scope_ebpf_common::object_wire::{OBJECT_CALL_BYTES, OBJECT_CALL_VERSION};
    let mut tail = [0u8; 240];
    put_u16(&mut tail, 0, OBJECT_CALL_VERSION);
    put_u16(&mut tail, 2, OBJECT_CALL_BYTES);
    tail[4..8].copy_from_slice(&begin[108..112]);
    tail[12] = OBJECT_LAYOUT_LP64;
    tail[13] = action;
    tail[16..32].copy_from_slice(&begin[88..104]);
    tail[112] = begin[126];
    tail[113] = begin[127];
    if action == OBJECT_ACTION_CREATE {
        put_u64(&mut tail, 32, 0x9090_9090_9090_9090);
        tail[114] = 1;
    }
    tail[128..200].copy_from_slice(&begin[128..200]);
    tail
}

/// END with an explicit CREATE result word (distinct keys for
/// multi-key histories). Shared with H9 tests.
pub(crate) fn end_bytes_result(
    begin: &[u8; 224],
    action: u8,
    rv: u64,
    ts_ns: u64,
    result: u64,
) -> [u8; 632] {
    let mut end = end_bytes(begin, action, rv, ts_ns);
    // Tail result word: record[392 + 32 .. 392 + 40].
    put_u64(&mut end, 424, result);
    end
}

/// GET END with explicit attribute cells (kind, status, value):
/// requested-only (unavailable status) or establishing (status 1
/// with a classifying scalar). Shared with H9 tests.
pub(crate) fn end_bytes_getattr(
    begin: &[u8; 224],
    rv: u64,
    ts_ns: u64,
    cells: &[(u8, u8, u16)],
) -> [u8; 632] {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_GET;
    let mut end = end_bytes(begin, OBJECT_ACTION_GET, rv, ts_ns);
    // Attribute list: tail[200..236] = record[592..628]; eight
    // 4-byte cells, inspected count at +32, flags at +33.
    assert!(cells.len() <= 8, "at most eight attribute cells");
    for (index, (kind, status, value)) in cells.iter().enumerate() {
        let base = 592 + index * 4;
        end[base] = *kind;
        end[base + 1] = *status;
        end[base + 2..base + 4].copy_from_slice(&value.to_le_bytes());
    }
    end[624] = cells.len() as u8;
    end[625] = 1;
    end
}

pub(crate) fn end_bytes(begin: &[u8; 224], action: u8, rv: u64, ts_ns: u64) -> [u8; 632] {
    use p11scope_ebpf_common::object_journal::*;
    let thread = u64::from_le_bytes(begin[8..16].try_into().unwrap());
    let sequence = u64::from_le_bytes(begin[16..24].try_into().unwrap());
    let mut bytes = [0u8; JOURNAL_END_FULL_BYTES];
    put_u16(&mut bytes, 0, JOURNAL_VERSION);
    put_u16(&mut bytes, 2, JOURNAL_END_FULL_BYTES as u16);
    bytes[4] = JOURNAL_KIND_END;
    put_u64(&mut bytes, 8, thread);
    put_u64(&mut bytes, 16, sequence);
    let mut payload = payload_for(begin, rv, ts_ns);
    payload[368..].copy_from_slice(&tail_for(begin, action));
    bytes[24..].copy_from_slice(&payload);
    bytes
}

/// Minimal valid absent-tail END for a no-row (neutral/lifecycle)
/// BEGIN: the absent bit set with 240 zero tail bytes.
pub(crate) fn end_bytes_absent(begin: &[u8; 224], rv: u64, ts_ns: u64) -> [u8; 632] {
    use p11scope_ebpf_common::object_journal::*;
    let mut bytes = end_bytes(begin, OBJECT_ACTION_CREATE, rv, ts_ns);
    bytes[5] = JOURNAL_END_TAIL_ABSENT;
    bytes[24 + 368..].fill(0);
    bytes
}

/// Producer field audit for P0a (no journal producer is activated):
///
/// - START image, slot/slot-id, flags and user type survive fill_call_event
///   exactly; the BEGIN also retains the entry IP/stamp and H7 inputs.
/// - START's entry time becomes BEGIN.entry_ns; END has return time and
///   the duration measured from that original entry.
/// - H7 absent session is 0/status 0; S1's absent word is SESSION_NONE.
///   OpenSession alone can replace that word after a successful out-read.
/// - Safe entry retains MECH_NONE and its pointer. capture_return_facts
///   can set VALUE or UNREADABLE; the optional unsafe entry can already
///   hold either state. Mechanism bits are an enum, not a monotonic mask.
/// - Return preserves output/async-session bits. Only mechanism state,
///   ARG_READ_FAILURE and ASYNC_VALUE_UNREADABLE can change there.
///
/// The S1 bytes below come from the actual shared return constructor,
/// not payload_for's equality-by-copy fixture. H7 tails still use the
/// existing validated fixture; this is not a live BEGIN producer proof.
fn producer_agreement_pair(
    name: &str,
    rewrite: impl FnOnce(
        &mut p11scope_ebpf_common::CallStart,
        &mut p11scope_ebpf_common::object_flow::ReturnEventFacts,
    ),
) -> ([u8; 224], [u8; 632]) {
    use p11scope_ebpf_common::object_capture::handle_status;
    use p11scope_ebpf_common::object_flow::{ReturnEventFacts, fill_call_event};
    use p11scope_ebpf_common::{ARG_NONE, CallStart, EventRecord, MECH_NONE, SESSION_NONE};
    assert!(matches!(
        name,
        "C_SignInit"
            | "C_OpenSession"
            | "C_Initialize"
            | "C_Finalize"
            | "C_CloseAllSessions"
            | "C_CreateObject"
            | "C_GetSessionInfo"
            | "C_AsyncGetID"
    ));
    let function = function_id(name);
    let semantics = crate::kinds::DESCRIPTORS[function as usize + 1];
    let rows = publish_object_descriptors();
    let mut begin = begin_bytes(1, 1, function, 0);
    // The generic BEGIN helper leaves inputs absent. Actual H7 entry
    // capture gives every descriptor-present nonzero handle VALUE;
    // the END tail must carry that same entry observation.
    for (index, argument) in rows[function as usize + 1].input_args.iter().enumerate() {
        if *argument != ARG_NONE {
            put_u64(&mut begin, 88 + 8 * index, SESSION + index as u64);
            begin[126 + index] = handle_status::VALUE;
        }
    }
    let entry_ns = u64::from_le_bytes(begin[48..56].try_into().unwrap());
    let mut start = CallStart {
        ts_ns: entry_ns,
        session: if semantics.session_arg == ARG_NONE {
            SESSION_NONE
        } else {
            SESSION
        },
        slot_id: if semantics.slot_arg == ARG_NONE {
            0
        } else {
            SLOT_ID
        },
        mechanism: MECH_NONE,
        mechanism_ptr: if semantics.mechanism_arg == ARG_NONE {
            0
        } else {
            0x1000
        },
        flags: if semantics.flags_arg == ARG_NONE {
            0
        } else {
            4
        },
        user_type: p11scope_ebpf_common::USER_TYPE_NONE,
        target_function: function,
        image: ImageIdentity {
            task_cookie: COOKIE,
            exec_id: EXEC,
        },
        ..Default::default()
    };
    if semantics.output_arg != ARG_NONE {
        start.capture |= capture::OUTPUT_NON_NULL;
        if semantics.lifecycle == p11scope_ebpf_common::lifecycle::OPEN_SESSION {
            start.out_ptr = 0x2000;
        }
    }
    let mut facts = ReturnEventFacts {
        ts_ns: entry_ns + 100,
        duration_ns: 100,
        rv: 0,
        mechanism: if start.mechanism_ptr == 0 {
            MECH_NONE
        } else {
            1
        },
        session: if start.out_ptr == 0 {
            start.session
        } else {
            0x9090
        },
        async_value: 0,
        capture_flags: if start.mechanism_ptr == 0 {
            start.capture
        } else {
            (start.capture & !capture::MECHANISM_MASK) | capture::MECHANISM_VALUE
        },
        pid_tgid: invocation_pid(1),
        cgroup_id: 1,
        root_affiliation: 0,
    };
    rewrite(&mut start, &mut facts);
    put_u64(
        &mut begin,
        80,
        if start.session == SESSION_NONE {
            0
        } else {
            start.session
        },
    );
    begin[125] = u8::from(start.session != SESSION_NONE);
    put_u64(&mut begin, 112, start.mechanism);
    put_u32(&mut begin, 120, start.capture);
    put_u64(&mut begin, 200, start.slot_id);
    put_u64(&mut begin, 208, start.flags);
    put_u32(&mut begin, 216, start.user_type);

    let mut base = EventRecord::default();
    // SAFETY: exclusively owned, aligned Event; the production helper
    // fills every byte of this padding-free wire value.
    unsafe {
        fill_call_event(
            &mut base.event,
            &start,
            u32::from_le_bytes(begin[104..108].try_into().unwrap()),
            &facts,
        )
    };
    base.continuity.entry_ip = ENTRY_IP;
    base.continuity.entry_stamp = InstanceStamp {
        epoch: 7,
        global: 8,
        fault: 9,
        file_slot_plus1: 3,
        flags: STAMP_VALID,
    };
    base.continuity.return_stamp = base.continuity.entry_stamp;
    let action = rows[function as usize + 1].action;
    let mut end = if action == 0 {
        end_bytes_absent(&begin, facts.rv, ENTRY_NS + 100)
    } else {
        end_bytes(&begin, action, facts.rv, ENTRY_NS + 100)
    };
    // SAFETY: EventRecord is the initialized, padding-free 368-byte
    // kernel wire value, with the same layout pinned by common tests.
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&base as *const EventRecord).cast::<u8>(),
            std::mem::size_of::<EventRecord>(),
        )
    };
    end[24..24 + bytes.len()].copy_from_slice(bytes);
    (begin, end)
}

fn producer_pair_agrees(begin: &[u8; 224], end: &[u8; 632]) -> bool {
    let rows = publish_object_descriptors();
    let JournalRecord::Begin(begin) =
        decode_journal_record(begin, &rows).expect("valid producer BEGIN")
    else {
        panic!("BEGIN shape")
    };
    let JournalRecord::End(end) = decode_journal_record(end, &rows).expect("valid producer END")
    else {
        panic!("END shape")
    };
    end_agrees_with_begin(&begin, &end)
}

#[test]
fn object_journal_agreement_accepts_producer_return_rewrites() {
    for name in [
        "C_SignInit",
        "C_OpenSession",
        "C_Finalize",
        "C_CloseAllSessions",
    ] {
        let (begin, end) = producer_agreement_pair(name, |_, _| {});
        assert!(
            producer_pair_agrees(&begin, &end),
            "legitimate return rewrite: {name}"
        );
    }
}

#[test]
fn object_journal_agreement_accepts_producer_unsafe_mechanism_transitions() {
    for entry_readable in [true, false] {
        let (begin, end) = producer_agreement_pair("C_SignInit", |start, facts| {
            if entry_readable {
                start.mechanism = 1;
                start.capture =
                    (start.capture & !capture::MECHANISM_MASK) | capture::MECHANISM_VALUE;
                facts.mechanism = 1;
                facts.capture_flags = (facts.capture_flags & !capture::MECHANISM_MASK)
                    | capture::MECHANISM_UNREADABLE
                    | capture::ARG_READ_FAILURE;
            } else {
                start.capture = (start.capture & !capture::MECHANISM_MASK)
                    | capture::MECHANISM_UNREADABLE
                    | capture::ARG_READ_FAILURE;
                facts.capture_flags |= capture::ARG_READ_FAILURE;
            }
        });
        assert!(
            producer_pair_agrees(&begin, &end),
            "entry readable={entry_readable}"
        );
    }
}

#[test]
fn object_journal_agreement_accepts_safe_unreadable_mechanism_return() {
    let (begin, end) = producer_agreement_pair("C_SignInit", |_, facts| {
        facts.mechanism = p11scope_ebpf_common::MECH_NONE;
        facts.capture_flags = (facts.capture_flags & !capture::MECHANISM_MASK)
            | capture::MECHANISM_UNREADABLE
            | capture::ARG_READ_FAILURE;
    });
    assert!(producer_pair_agrees(&begin, &end));
}

#[test]
fn object_journal_agreement_accepts_producer_open_session_outcomes() {
    use p11scope_ebpf_common::SESSION_NONE;
    for outcome in [
        "pending-out-read",
        "failed-rv",
        "null-out",
        "entry-unreadable-out",
        "return-unreadable-word",
    ] {
        let (begin, end) = producer_agreement_pair("C_OpenSession", |start, facts| match outcome {
            "pending-out-read" => facts.rv = 0x204,
            "failed-rv" => {
                facts.rv = 5;
                facts.session = SESSION_NONE;
            }
            "null-out" | "entry-unreadable-out" => {
                start.out_ptr = 0;
                start.capture = if outcome == "null-out" {
                    capture::OUTPUT_NULL
                } else {
                    capture::OUTPUT_UNREADABLE | capture::ARG_READ_FAILURE
                };
                facts.capture_flags = start.capture;
                facts.session = SESSION_NONE;
            }
            "return-unreadable-word" => facts.session = SESSION_NONE,
            _ => unreachable!(),
        });
        assert!(
            producer_pair_agrees(&begin, &end),
            "legitimate OpenSession outcome: {outcome}"
        );
    }
}

#[test]
fn object_journal_agreement_keeps_producer_identity_exact() {
    for name in ["C_CreateObject", "C_GetSessionInfo"] {
        let (begin, end) = producer_agreement_pair(name, |_, _| {});
        assert!(
            producer_pair_agrees(&begin, &end),
            "unchanged producer call agrees: {name}"
        );
        for offset in [16, 32, 40, 56, 104, 112, 288, 296, 328, 336] {
            let mut changed = end;
            changed[24 + offset] ^= 1;
            assert!(
                !producer_pair_agrees(&begin, &changed),
                "immutable {name} field at {offset}"
            );
        }
    }
}

#[test]
fn object_journal_producer_ordinary_matching_keeps_entry_and_session_exact() {
    use p11scope_ebpf_common::SESSION_NONE;
    let (begin, end) = producer_agreement_pair("C_GetSessionInfo", |_, _| {});
    for session in [0, SESSION_NONE] {
        let mut changed = end;
        put_u64(&mut changed, 24 + 32, session);
        assert!(
            !producer_pair_agrees(&begin, &changed),
            "GetSessionInfo is not sessionless: {session}"
        );
    }
    let rows = publish_object_descriptors();
    let JournalRecord::Begin(begin) = decode_journal_record(&begin, &rows).unwrap() else {
        panic!("BEGIN")
    };
    let JournalRecord::End(end) = decode_journal_record(&end, &rows).unwrap() else {
        panic!("END")
    };
    let event = end.payload_base().event;
    assert!(ordinary_matches_begin(&event, 2, &begin, 1));
    let mut wrong_entry = event;
    wrong_entry.duration_ns += 1;
    assert!(
        !ordinary_matches_begin(&wrong_entry, 2, &begin, 1),
        "a later return with another entry is not corroboration"
    );
    for session in [0, SESSION_NONE, event.session ^ 1] {
        let mut changed = event;
        changed.session = session;
        assert!(
            !ordinary_matches_begin(&changed, 2, &begin, 1),
            "session argument 0 remains exact: {session}"
        );
    }
}

/// Test-only refused-BEGIN mirror of the production capacity-refusal
/// path: the same cut and identity the adapter would retain.
fn refused_of_begin(begin: &ValidatedJournalBegin, cut: u64) -> RefusedBegin {
    RefusedBegin::of_begin(cut, begin, (begin.image_cookie(), begin.image_exec()))
}

/// Decode one producer pair into its BEGIN plus the preserved CALL
/// (the END's embedded ordinary return event) for the ordinary
/// corroboration twins.
fn ordinary_match_pair(
    name: &str,
    rewrite: impl FnOnce(
        &mut p11scope_ebpf_common::CallStart,
        &mut p11scope_ebpf_common::object_flow::ReturnEventFacts,
    ),
) -> (ValidatedJournalBegin, Event) {
    let (begin_bytes, end_bytes) = producer_agreement_pair(name, rewrite);
    let rows = publish_object_descriptors();
    let JournalRecord::Begin(begin) = decode_journal_record(&begin_bytes, &rows).unwrap() else {
        panic!("BEGIN")
    };
    let JournalRecord::End(end) = decode_journal_record(&end_bytes, &rows).unwrap() else {
        panic!("END")
    };
    (begin, end.payload_base().event)
}

#[test]
fn object_journal_ordinary_matching_accepts_get_id_value_unreadable_on_ok() {
    // A GetID whose END was lost carries bit 6 only on its preserved
    // CALL; it must still corroborate its BEGIN (open or refused).
    // The claim fingerprint is a separate exact check, so this alone
    // does not release a seal hold. Unreachable in production today:
    // async controls are negative-only, never admitted to the
    // open/refused tables.
    assert_eq!(
        endpoint_class(function_id("C_AsyncGetID")),
        Some(EndpointClass::NegativeOnlyAffecting),
        "the exemption is a no-op until async controls are tracked"
    );
    let (begin, event) = ordinary_match_pair("C_AsyncGetID", |_, facts| {
        facts.capture_flags |= capture::ASYNC_VALUE_UNREADABLE;
    });
    assert!(ordinary_matches_begin(&event, 2, &begin, 1));
    assert!(ordinary_matches_refused(
        &event,
        2,
        &refused_of_begin(&begin, 1)
    ));
}

#[test]
fn object_journal_ordinary_matching_refuses_value_unreadable_elsewhere() {
    // The bit-6 allowance is GetID+OK with the mechanism word
    // unchanged: any other function, a failed return, bit 6 beside
    // another change, or a changed mechanism still refuses on both
    // ordinary matchers.
    for shape in [
        "other-function",
        "failed-get-id",
        "bit-beside-another-change",
        "changed-mechanism",
    ] {
        let name = if shape == "other-function" {
            "C_GetSessionInfo"
        } else {
            "C_AsyncGetID"
        };
        let (begin, event) = ordinary_match_pair(name, |_, facts| {
            facts.capture_flags |= capture::ASYNC_VALUE_UNREADABLE;
            match shape {
                "failed-get-id" => facts.rv = 5,
                "bit-beside-another-change" => {
                    facts.capture_flags |= capture::ARG_READ_FAILURE;
                }
                "changed-mechanism" => facts.mechanism ^= 1,
                _ => {}
            }
        });
        assert!(
            !ordinary_matches_begin(&event, 2, &begin, 1),
            "open BEGIN: {shape}"
        );
        assert!(
            !ordinary_matches_refused(&event, 2, &refused_of_begin(&begin, 1)),
            "refused BEGIN: {shape}"
        );
    }
}

#[test]
fn object_journal_agreement_refuses_unrelated_return_capture_changes() {
    let (begin, end) = producer_agreement_pair("C_CreateObject", |_, facts| {
        facts.capture_flags |= capture::ARG_READ_FAILURE;
    });
    assert!(
        !producer_pair_agrees(&begin, &end),
        "no mechanism-read failure on CreateObject"
    );
    for added in [capture::OUTPUT_NON_NULL, capture::ASYNC_SESSION] {
        let (begin, end) = producer_agreement_pair("C_SignInit", |_, facts| {
            facts.capture_flags |= added;
        });
        assert!(
            !producer_pair_agrees(&begin, &end),
            "entry-only capture bit {added}"
        );
    }
    let (begin, end) = producer_agreement_pair("C_SignInit", |start, facts| {
        start.mechanism = 0;
        start.capture = (start.capture & !capture::MECHANISM_MASK) | capture::MECHANISM_VALUE;
        facts.mechanism = 1;
    });
    assert!(
        !producer_pair_agrees(&begin, &end),
        "mechanism zero is a captured value, not NONE"
    );
}

#[test]
fn object_journal_agreement_refuses_unregistered_bit_beside_non_value() {
    // The journal lane never produces the unregistered bit (the
    // Detailed object alone publishes it): beside any non-VALUE
    // state it is a malformed return, and beside VALUE the
    // unproduced-transitions pin refuses it too.
    for state in [
        capture::MECHANISM_NONE,
        capture::MECHANISM_NULL,
        capture::MECHANISM_UNREADABLE,
    ] {
        let (begin, end) = producer_agreement_pair("C_SignInit", |_, facts| {
            facts.capture_flags = (facts.capture_flags & !capture::MECHANISM_MASK)
                | state
                | capture::MECHANISM_UNREGISTERED;
        });
        assert!(
            !producer_pair_agrees(&begin, &end),
            "unregistered bit beside non-VALUE state {state}"
        );
    }
}

#[test]
fn object_journal_begin_carrying_unregistered_bit_refuses_at_decode() {
    // No entry path publishes the bit: the frozen BEGIN
    // CAPTURE_MASK refuses a capture word carrying it.
    let rows = publish_object_descriptors();
    let (mut begin, _) = producer_agreement_pair("C_SignInit", |_, _| {});
    let word = u32::from_le_bytes(begin[120..124].try_into().unwrap());
    begin[120..124].copy_from_slice(&(word | capture::MECHANISM_UNREGISTERED).to_le_bytes());
    assert!(decode_journal_record(&begin, &rows).is_none());
}

#[test]
fn object_journal_agreement_refuses_unwritten_open_session_results() {
    let (begin, end) = producer_agreement_pair("C_OpenSession", |_, facts| {
        facts.rv = 5;
    });
    assert!(
        !producer_pair_agrees(&begin, &end),
        "failed return cannot rewrite session"
    );
    let (begin, end) = producer_agreement_pair("C_OpenSession", |start, facts| {
        start.out_ptr = 0;
        start.capture = capture::OUTPUT_NULL;
        facts.capture_flags = start.capture;
    });
    assert!(
        !producer_pair_agrees(&begin, &end),
        "NULL out-pointer cannot supply a new handle"
    );
}

#[test]
fn object_journal_return_rewrites_follow_native_rv_and_output_gates() {
    for rv in [0, 0x204, 5, 0x150] {
        let (begin, end) = producer_agreement_pair("C_SignInit", |_, facts| facts.rv = rv);
        assert_eq!(producer_pair_agrees(&begin, &end), matches!(rv, 0 | 0x204));
        let (begin, end) = producer_agreement_pair("C_OpenSession", |_, facts| facts.rv = rv);
        assert_eq!(producer_pair_agrees(&begin, &end), matches!(rv, 0 | 0x204));
    }
    for output in [
        capture::OUTPUT_NONE,
        capture::OUTPUT_NULL,
        capture::OUTPUT_UNREADABLE,
    ] {
        let (begin, end) = producer_agreement_pair("C_OpenSession", |start, facts| {
            start.out_ptr = 0;
            start.capture = output;
            facts.capture_flags = output;
        });
        assert!(!producer_pair_agrees(&begin, &end));
    }
    for status in [
        p11scope_ebpf_common::object_capture::handle_status::UNREADABLE,
        p11scope_ebpf_common::object_capture::handle_status::INVALID_SPAN,
    ] {
        let (mut begin, end) = producer_agreement_pair("C_Finalize", |_, _| {});
        begin[125] = status;
        assert!(!producer_pair_agrees(&begin, &end), "unknown is not absent");
    }
    let (mut begin, end) = producer_agreement_pair("C_GetSessionInfo", |start, facts| {
        start.session = 0;
        facts.session = 0;
    });
    begin[125] = p11scope_ebpf_common::object_capture::handle_status::INVALID_ZERO;
    assert!(
        producer_pair_agrees(&begin, &end),
        "argument zero stays zero"
    );
}

#[test]
fn object_journal_return_rewrites_keep_captured_zero_and_sentinel_exact() {
    for captured in [0, 1, u64::MAX] {
        for unreadable in [false, true] {
            let (begin, end) = producer_agreement_pair("C_SignInit", |start, facts| {
                start.mechanism = captured;
                start.capture = capture::MECHANISM_VALUE;
                facts.mechanism = captured;
                facts.capture_flags = if unreadable {
                    capture::MECHANISM_UNREADABLE | capture::ARG_READ_FAILURE
                } else {
                    capture::MECHANISM_VALUE
                };
            });
            assert!(producer_pair_agrees(&begin, &end));
        }
        let (begin, end) = producer_agreement_pair("C_SignInit", |start, facts| {
            start.mechanism = captured;
            start.capture = capture::MECHANISM_VALUE;
            facts.mechanism = captured ^ 1;
        });
        assert!(
            !producer_pair_agrees(&begin, &end),
            "captured VALUE={captured}"
        );
    }
}

#[test]
fn object_journal_return_rewrites_refuse_unproduced_capture_transitions() {
    for poison in [
        "cleared-entry-failure",
        "new-success-failure",
        "unreadable-without-failure",
        "null-to-value",
        "unreadable-changed-word",
        "uncaptured-nonsentinel",
        "async-return-bit",
        "unknown-bit",
    ] {
        let (begin, end) = producer_agreement_pair("C_SignInit", |start, facts| match poison {
            "cleared-entry-failure" => {
                start.capture = capture::MECHANISM_UNREADABLE | capture::ARG_READ_FAILURE;
                facts.capture_flags = capture::MECHANISM_VALUE;
            }
            "new-success-failure" => facts.capture_flags |= capture::ARG_READ_FAILURE,
            "unreadable-without-failure" => {
                facts.mechanism = start.mechanism;
                facts.capture_flags = capture::MECHANISM_UNREADABLE;
            }
            "null-to-value" => start.capture = capture::MECHANISM_NULL,
            "unreadable-changed-word" => {
                facts.capture_flags = capture::MECHANISM_UNREADABLE | capture::ARG_READ_FAILURE;
            }
            "uncaptured-nonsentinel" => start.mechanism = 0,
            "async-return-bit" => facts.capture_flags |= capture::ASYNC_VALUE_UNREADABLE,
            "unknown-bit" => facts.capture_flags |= 0x80,
            _ => unreachable!(),
        });
        assert!(!producer_pair_agrees(&begin, &end), "{poison}");
    }
    let (begin, end) = producer_agreement_pair("C_GetSessionInfo", |_, facts| {
        facts.mechanism = 1;
        facts.capture_flags = capture::MECHANISM_VALUE;
    });
    assert!(!producer_pair_agrees(&begin, &end), "no mechanism argument");
}

#[test]
fn object_journal_agreement_accepts_get_id_value_unreadable_on_ok() {
    // Null-output / unreadable-id GetID: an OK return may gain
    // ONLY the value-unreadable bit, with the mechanism word
    // unchanged.
    let (begin, end) = producer_agreement_pair("C_AsyncGetID", |_, facts| {
        facts.capture_flags |= capture::ASYNC_VALUE_UNREADABLE;
    });
    assert!(producer_pair_agrees(&begin, &end));
}

#[test]
fn object_journal_agreement_refuses_value_unreadable_elsewhere() {
    // The bit-6 allowance is GetID+OK only: a failed GetID, any
    // other function, or a cleared bit still refuses — as does bit 6
    // beside any other change.
    let (begin, end) = producer_agreement_pair("C_AsyncGetID", |_, facts| {
        facts.rv = 5;
        facts.capture_flags |= capture::ASYNC_VALUE_UNREADABLE;
    });
    assert!(!producer_pair_agrees(&begin, &end), "failed GetID");
    let (begin, end) = producer_agreement_pair("C_GetSessionInfo", |_, facts| {
        facts.capture_flags |= capture::ASYNC_VALUE_UNREADABLE;
    });
    assert!(!producer_pair_agrees(&begin, &end), "other function");
    let (begin, end) = producer_agreement_pair("C_AsyncGetID", |start, _| {
        start.capture |= capture::ASYNC_VALUE_UNREADABLE;
    });
    assert!(!producer_pair_agrees(&begin, &end), "cleared bit");
    let (begin, end) = producer_agreement_pair("C_AsyncGetID", |_, facts| {
        facts.capture_flags |= capture::ASYNC_VALUE_UNREADABLE | capture::ARG_READ_FAILURE;
    });
    assert!(
        !producer_pair_agrees(&begin, &end),
        "bit beside another change"
    );
    let (begin, end) = producer_agreement_pair("C_AsyncGetID", |_, facts| {
        facts.capture_flags |= capture::ASYNC_VALUE_UNREADABLE;
        facts.mechanism ^= 1;
    });
    assert!(
        !producer_pair_agrees(&begin, &end),
        "bit with changed mechanism"
    );
}

#[test]
fn object_journal_return_rewrites_bound_new_ilp32_words() {
    use p11scope_ebpf_common::object_wire::OBJECT_LAYOUT_ILP32;
    // Structural word-width coverage, not live ILP32 Joint admission.
    for returned in [0, u64::from(u32::MAX), u64::from(u32::MAX) + 1] {
        let (mut begin, end) = producer_agreement_pair("C_OpenSession", |start, facts| {
            start.slot_id = 7;
            facts.session = returned;
        });
        begin[124] = OBJECT_LAYOUT_ILP32;
        assert_eq!(
            producer_pair_agrees(&begin, &end),
            returned <= u64::from(u32::MAX)
        );

        let (mut begin, mut end) = producer_agreement_pair("C_SignInit", |start, facts| {
            start.session = 42;
            facts.session = 42;
            facts.mechanism = returned;
        });
        // Use native-width H7 entry facts as well as the real S1
        // constructor. The mechanism is the only varying return word.
        begin[124] = OBJECT_LAYOUT_ILP32;
        put_u64(&mut begin, 56, 0x4000);
        put_u64(&mut begin, 88, 7);
        put_u64(&mut end, 24 + 328, 0x4000);
        put_u64(&mut end, 24 + 368 + 16, 7);
        end[24 + 368 + 12] = OBJECT_LAYOUT_ILP32;
        assert_eq!(
            producer_pair_agrees(&begin, &end),
            returned <= u64::from(u32::MAX)
        );
        if returned <= u64::from(u32::MAX) {
            end[24 + 368 + 12] = OBJECT_LAYOUT_LP64;
            assert!(!producer_pair_agrees(&begin, &end), "layout is immutable");
        }
    }
}

#[test]
fn object_journal_return_rewrites_preserve_exact_tail_evidence() {
    let (begin, end) = producer_agreement_pair("C_SignInit", |_, _| {});
    assert!(producer_pair_agrees(&begin, &end));
    let mut changed_input = end;
    changed_input[24 + 368 + 16] ^= 1;
    assert!(!producer_pair_agrees(&begin, &changed_input));
    let mut changed_status = end;
    put_u64(&mut changed_status, 24 + 368 + 16, 0);
    changed_status[24 + 368 + 112] =
        p11scope_ebpf_common::object_capture::handle_status::UNREADABLE;
    assert!(!producer_pair_agrees(&begin, &changed_status));
    let mut changed_descriptor = end;
    put_u32(
        &mut changed_descriptor,
        24 + 368 + 4,
        function_id("C_VerifyInit") + 1,
    );
    assert!(!producer_pair_agrees(&begin, &changed_descriptor));

    let (begin, mut end) = producer_agreement_pair("C_CreateObject", |_, _| {});
    end[24 + 368 + 128 + 33] = p11scope_ebpf_common::object_wire::OBJECT_ATTR_LIST_UNINSPECTED;
    assert!(
        !producer_pair_agrees(&begin, &end),
        "requested lists are immutable"
    );
}

pub(crate) fn abandon_bytes(
    thread: u64,
    sequence: u64,
    reason: u32,
    image: (u64, u64),
) -> [u8; 64] {
    use p11scope_ebpf_common::object_journal::*;
    let mut bytes = [0u8; JOURNAL_ABANDON_BYTES];
    put_u16(&mut bytes, 0, JOURNAL_VERSION);
    put_u16(&mut bytes, 2, JOURNAL_ABANDON_BYTES as u16);
    bytes[4] = JOURNAL_KIND_ABANDON;
    put_u64(&mut bytes, 8, thread);
    put_u64(&mut bytes, 16, sequence);
    put_u64(&mut bytes, 24, invocation_pid(thread));
    put_u64(&mut bytes, 32, image.0);
    put_u64(&mut bytes, 40, image.1);
    put_u32(&mut bytes, 48, 11);
    put_u32(&mut bytes, 52, reason);
    put_u64(&mut bytes, 56, invocation_entry_ns(thread, sequence));
    bytes
}

/// One ordinary CALL corroborating `begin`: the same seven-word call
/// identity read from the BEGIN, returned after entry, completed
/// (non-pending) rv. Shared with H9 tests.
pub(crate) fn ordinary_for(begin: &[u8; 224], rv: u64) -> Event {
    let entry_ns = u64::from_le_bytes(begin[48..56].try_into().unwrap());
    Event {
        ts_ns: entry_ns + 100,
        duration_ns: 100,
        pid_tgid: u64::from_le_bytes(begin[24..32].try_into().unwrap()),
        session: u64::from_le_bytes(begin[80..88].try_into().unwrap()),
        slot_id: u64::from_le_bytes(begin[200..208].try_into().unwrap()),
        mechanism: u64::from_le_bytes(begin[112..120].try_into().unwrap()),
        flags: u64::from_le_bytes(begin[208..216].try_into().unwrap()),
        rv,
        slot: u32::from_le_bytes(begin[104..108].try_into().unwrap()),
        user_type: u32::from_le_bytes(begin[216..220].try_into().unwrap()),
        capture: u32::from_le_bytes(begin[120..124].try_into().unwrap()),
        event_type: p11scope_ebpf_common::event_type::CALL,
        image: ImageIdentity {
            task_cookie: u64::from_le_bytes(begin[32..40].try_into().unwrap()),
            exec_id: u64::from_le_bytes(begin[40..48].try_into().unwrap()),
        },
        root_affiliation: 0,
        ..Default::default()
    }
}

/// The H3 attestation fixture: a real pinned provider manifest, a real
/// prepared subset, a real routed instance id and real admission. The
/// journal key binding traverses actual Session/admission authority;
/// only the ring bytes and fault cell are scripted.
/// Functions the attestation fixture resolves in its provider
/// manifest: every modeled function journal tests stage needs an
/// admittable plan slot, since each staged call converts only
/// under its own H3 admission claim.
const ADMITTABLE_FUNCTIONS: [&str; 33] = [
    "C_CreateObject",
    "C_GetAttributeValue",
    "C_SignInit",
    "C_Sign",
    "C_VerifyInit",
    "C_Verify",
    "C_SignMessage",
    "C_DestroyObject",
    // H9 S1-matrix extensions, appended so the T3 indices above
    // (and their legacy offsets) never shift.
    "C_SignUpdate",
    "C_SignFinal",
    "C_OpenSession",
    "C_CloseSession",
    "C_SessionCancel",
    "C_MessageSignInit",
    "C_MessageSignFinal",
    // H9 key-role extension (dual-reference direct call).
    "C_WrapKey",
    // 6.07a lifecycle extensions, appended for the same reason.
    "C_Initialize",
    "C_CopyObject",
    "C_FindObjectsInit",
    "C_FindObjects",
    "C_FindObjectsFinal",
    "C_CloseAllSessions",
    "C_Finalize",
    // Packet 6.07c KEM extension, appended for the same reason.
    "C_EncapsulateKey",
    "C_DecapsulateKey",
    // Seal-bound metadata invalidation (cross-session writes),
    // appended for the same reason.
    "C_SetAttributeValue",
    // F16 residual: requested-only keygen templates reach the
    // joint scene, appended for the same reason.
    "C_GenerateKey",
    // Fix round 4: the keypair private-half twin drives a full
    // pair call through the joint scene, appended for the same
    // reason.
    "C_GenerateKeyPair",
    // Fix round 5: the unwrap twin drives a full unwrap call
    // through the joint scene, appended for the same reason.
    "C_UnwrapKey",
    // Fix round 7: effect-free-read disposal twins (pure-read
    // Access) and operation-mutating doom guards
    // (OperationImport, operation-feeding Access), appended
    // for the same reason.
    "C_GetObjectSize",
    "C_SetOperationState",
    "C_DigestKey",
    // Quarantine-end: the session/logout twin drives a logout
    // through the joint scene, appended for the same reason.
    "C_Logout",
];

/// v3-only functions, resolved on the 3.0 interface surface
/// (they ride no legacy table) at `start + 64 + stride`, clear of
/// the legacy `start + index` band.
const V3_ONLY_FUNCTIONS: [&str; 6] = [
    "C_SignMessage",
    "C_MessageSignInit",
    "C_MessageSignFinal",
    "C_SessionCancel",
    // Packet 6.07c KEM (v3.2 surface): appended so existing
    // strides (and their offsets) never shift.
    "C_EncapsulateKey",
    "C_DecapsulateKey",
];

/// Genuine-bind identity answers: the cookie queries the bind
/// proof makes against the Detailed domain.
#[derive(Default)]
struct BindIdentity {
    answers: std::collections::HashMap<(u32, NativeDomainId), crate::attach::capture::CookieQuery>,
}

impl crate::discovery::native_binding::NativeIdentity<crate::process::PidPin> for BindIdentity {
    fn owner_image(&mut self, _pid: u32) -> Option<crate::discovery::native_binding::BoundImage> {
        None
    }

    fn query_cookie(
        &mut self,
        domain: NativeDomainId,
        pin: &crate::process::PidPin,
    ) -> crate::attach::capture::CookieQuery {
        self.answers
            .get(&(pin.pid(), domain))
            .cloned()
            .unwrap_or(crate::attach::capture::CookieQuery::NoCookie)
    }
}

std::thread_local! {
    static BIND_SIGHT_NS: std::cell::Cell<u64> = const { std::cell::Cell::new(1_005) };
}

fn bind_sight_clock() -> Option<u64> {
    BIND_SIGHT_NS.with(|clock| Some(clock.get()))
}

/// One genuine bind through the coordinator's real proof: admit the
/// pid, map the module completely, answer the identity query, prove
/// the image to the domain, duplicate the live pin and run the bind
/// proof. Returns the bound caller; the binding reads back from the
/// coordinator. Mirrors the custody-chain scene's proven shape.
#[allow(clippy::too_many_arguments)]
fn genuine_bind(
    coordinator: &mut crate::discovery::engine::inventory_coordinator::InventoryCoordinator<
        crate::discovery::caller_registry::OsProcessSource,
    >,
    identity: &mut BindIdentity,
    pid: u32,
    module: &crate::discovery::caller_registry::ModuleKey,
    domain: NativeDomainId,
    image: ImageIdentity,
) -> crate::discovery::caller_registry::CallerId {
    use crate::attach::capture::{
        CaptureHealth, CapturePhase, CookieQuery, DiscoveryBatch, DomainCookie, ScopeCustody,
        WitnessBatch, WitnessRow,
    };
    use crate::discovery::caller_registry::{AdmissionState, ImageAuthority, ModuleInfo};
    use crate::discovery::engine::inventory_coordinator::NativeBatch;
    use crate::discovery::inventory_attach_set::{AttachObjectId, EndpointId};
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let info = ModuleInfo {
        path: "/task3/provider.so".into(),
        key: module.clone(),
        double_loaded: false,
        build_id: None,
        identity_source: Some("task3".into()),
        admission: AdmissionState::Admitted,
        admission_class: Some("exact".into()),
        admission_endpoints: Some(1),
        admission_reasons: Vec::new(),
    };
    coordinator
        .registry_mut()
        .note_mapping(caller, pid, info, 60);
    coordinator.commit_batch(false).unwrap();
    identity.answers.insert(
        (pid, domain),
        CookieQuery::Cookie(DomainCookie::scripted(domain, image.task_cookie)),
    );
    let witness = |domain: NativeDomainId, rows: Vec<WitnessRow>, at_ns: u64| WitnessBatch {
        domain,
        phase: CapturePhase::Active,
        rows,
        integrity: Vec::new(),
        integrity_total: 0,
        visited: 0,
        sweep_completed: true,
        sweeps_completed: 1,
        row_bound_reached: false,
        deadline_reached: false,
        read_failures: Vec::new(),
        unrecorded_rows: 0,
        sweep_gaps: false,
        counts: Vec::new(),
        refresh_sweep_completed: true,
        refresh_sweep_gaps: false,
        refresh_deadline_reached: false,
        refresh_sweeps_completed: 1,
        seen_rows: 0,
        pair_limit: 65_536,
        health: CaptureHealth {
            discovery_counters: Some([0; 5]),
            ..CaptureHealth::default()
        },
        health_regression: None,
        health_unproven: None,
        health_baseline_ns: 0,
        health_read_ns: at_ns,
        rows_anchor_ns: at_ns + 1,
        rows_read_ns: at_ns + 1,
        counts_read_ns: at_ns + 1,
        changed_objects: Vec::new(),
        custody: ScopeCustody::System,
        custody_proven_ns: None,
        lifecycle_proven_ns: u64::MAX,
        lifecycle_loss: None,
        unsettled: false,
    };
    let rows = vec![WitnessRow::scripted(
        domain,
        image.task_cookie,
        image.exec_id,
        AttachObjectId::scripted(0),
        EndpointId(0),
        pid,
        100,
    )];
    coordinator.stage_native(
        NativeBatch::Witness(Box::new(witness(domain, rows, 1_000))),
        identity,
        1_002,
    );
    coordinator.stage_native(
        NativeBatch::Lifecycle(DiscoveryBatch::scripted(domain, Vec::new(), 1_010)),
        identity,
        1_011,
    );
    coordinator.stage_native(
        NativeBatch::Witness(Box::new(witness(domain, Vec::new(), 1_020))),
        identity,
        1_022,
    );
    coordinator.commit_batch(false).unwrap();
    let pin = std::sync::Arc::new(
        coordinator
            .adapter()
            .live_pin(pid)
            .and_then(|(_, pin)| pin.try_clone().ok())
            .unwrap(),
    );
    coordinator
        .bind_semantic_caller_with_pin(caller, module.clone(), domain, image, identity, pin)
        .unwrap_or_else(|refusal| {
            panic!("genuine_bind pid={pid} domain={domain:?} image={image:?}: {refusal:?}")
        });
    caller
}

pub(crate) struct AttestationFixture {
    _dir: tempfile::TempDir,
    subset: Option<AttestedSubset>,
    coordinator: crate::discovery::engine::inventory_coordinator::InventoryCoordinator<
        crate::discovery::caller_registry::OsProcessSource,
    >,
    identity: BindIdentity,
    primary: crate::discovery::caller_registry::CallerId,
    domain: NativeDomainId,
    image: ImageIdentity,
    router: InstanceId,
    functions: BTreeMap<String, (u32, Endpoint)>,
    next_token: u64,
    attachment: crate::attach::AttachedSemanticSet,
    /// The fixture's bound incarnation: a live sleeper the
    /// primary binding pins. Owned so custody tests can reap
    /// the exact pin the binding holds (drop reaps).
    child: std::process::Child,
}

impl Drop for AttestationFixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl AttestationFixture {
    pub(crate) fn new(image: ImageIdentity) -> Self {
        Self::with_quiet_function(image, false)
    }

    pub(crate) fn new_with_quiet_function(image: ImageIdentity) -> Self {
        Self::with_quiet_function(image, true)
    }

    fn with_quiet_function(image: ImageIdentity, quiet: bool) -> Self {
        use p11scope_manifest::identity::{inspect_file, mapping_file_key, open_object};
        use p11scope_manifest::manifest::*;
        let admitted_functions: Vec<_> = ADMITTABLE_FUNCTIONS
            .into_iter()
            .chain(quiet.then_some("C_GetSessionInfo"))
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider.so");
        std::fs::copy("/bin/true", &path).unwrap();
        let file = open_object(&path).unwrap();
        let inspected = inspect_file(&file).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let start = inspected
            .executable_ranges
            .iter()
            .find(|(a, b)| b - a > 64 + admitted_functions.len() as u64)
            .unwrap()
            .0;
        let functions: Vec<FunctionRecord> =
            match pkcs11_module::tables_for(pkcs11_module::Surface::LegacyFunctionList {
                version: cryptoki_sys::CK_VERSION {
                    major: 2,
                    minor: 40,
                },
            }) {
                pkcs11_module::TableSet::Walk(spans) => spans
                    .iter()
                    .flat_map(|span| span.fields())
                    .map(|field| {
                        let resolution = admitted_functions
                            .iter()
                            .position(|name| *name == field.name)
                            .map(|index| Resolution::Resolved {
                                object: 0,
                                file_offset: start + index as u64,
                            })
                            .unwrap_or(Resolution::NullPointer);
                        FunctionRecord {
                            name: field.name.into(),
                            resolution,
                        }
                    })
                    .collect(),
                _ => panic!("2.40 is a full standard table"),
            };
        // The v3-only functions ride no legacy table: resolve
        // each on a v3 interface surface (canonical V3_2 walk
        // order, a strict superset of V3_0) at `start + 64 +
        // stride`, clear of the legacy `start + index` band.
        let message_functions: Vec<FunctionRecord> =
            match pkcs11_module::tables_for(pkcs11_module::Surface::StandardInterface {
                version: cryptoki_sys::CK_VERSION { major: 3, minor: 2 },
            }) {
                pkcs11_module::TableSet::Walk(spans) => spans
                    .iter()
                    .flat_map(|span| span.fields())
                    .map(|field| {
                        let resolution = V3_ONLY_FUNCTIONS
                            .iter()
                            .position(|name| *name == field.name)
                            .map(|stride| Resolution::Resolved {
                                object: 0,
                                file_offset: start + 64 + stride as u64,
                            })
                            .unwrap_or(Resolution::NullPointer);
                        FunctionRecord {
                            name: field.name.into(),
                            resolution,
                        }
                    })
                    .collect(),
                _ => panic!("3.2 is a full standard table"),
            };
        let path = path.to_str().unwrap().to_string();
        let manifest = Manifest {
            schema: p11scope_manifest::manifest::SCHEMA.into(),
            module_path: path.clone(),
            objects: vec![ObjectRecord {
                id: 0,
                path: path.clone(),
                identity: inspected.identity.clone(),
            }],
            provenance_objects: vec![ProvenanceObject {
                path,
                device_major: mapping.device_major,
                device_minor: mapping.device_minor,
                inode: mapping.inode,
                identity: inspected.identity,
            }],
            interface_list: Acquisition::Ok,
            surfaces: vec![
                SurfaceRecord {
                    source: SurfaceSource::LegacyFunctionList,
                    acquisition: Acquisition::Ok,
                    version: Some(Version {
                        major: 2,
                        minor: 40,
                    }),
                    walk: WalkOutcome::Full,
                    functions,
                },
                SurfaceRecord {
                    source: SurfaceSource::Interface {
                        index: 0,
                        raw_name_hex: Some("504b4353203131".into()),
                        name_lossy: Some("PKCS 11".into()),
                        name_error: None,
                        flags: 0,
                        classification: InterfaceClassification::ExactStandard,
                    },
                    acquisition: Acquisition::Ok,
                    version: Some(Version { major: 3, minor: 2 }),
                    walk: WalkOutcome::Full,
                    functions: message_functions,
                },
            ],
            vendor_interfaces: Vec::new(),
            alias_groups: Vec::new(),
            selection_evidence: Default::default(),
            getters: Vec::new(),
        };
        let problems = crate::manifest_input::validate_structure(&manifest);
        assert!(problems.is_empty(), "fixture manifest: {problems:?}");
        let pinning = crate::discovery::identity::pin_manifest_objects_deferred(&manifest).unwrap();
        assert!(pinning.stale.is_empty());
        let pins = pinning.pins;
        let operator = dir.path().join("operator-input.json");
        std::fs::write(&operator, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let mut engine =
            crate::discovery::engine::inventory_coordinator::semantics::engine_for_test(
                Vec::new(),
                Vec::new(),
                pins.clone(),
            );
        let prepared =
            crate::discovery::engine::inventory_coordinator::semantics::prepare_attested_subset(
                &mut engine,
                std::slice::from_ref(&operator),
            );
        let subset = prepared.subset.expect("nonempty validated operator subset");
        let mut functions = BTreeMap::new();
        for name in admitted_functions {
            let slot = subset
                .plan()
                .slots
                .iter()
                .find(|slot| slot.names.len() == 1 && slot.names[0] == name)
                .unwrap_or_else(|| {
                    let names: Vec<_> = subset
                        .plan()
                        .slots
                        .iter()
                        .map(|slot| slot.names.clone())
                        .collect();
                    panic!("{name} slot; have {names:?}")
                });
            functions.insert(
                name.to_string(),
                (
                    slot.index,
                    Endpoint {
                        object: slot.object,
                        file_slot: 0,
                        offset: slot.file_offset,
                    },
                ),
            );
        }
        let pin = pins.pinned().next().unwrap();
        let module = ModuleKey::physical(
            pin.key.device.major,
            pin.key.device.minor,
            pin.key.inode,
            Some(pin.sha256.to_owned()),
            pin.path,
        );
        let domain = NativeDomainId::mint();
        // The bound incarnation is an owned sleeper, not the test
        // process: custody tests reap the exact pin the primary
        // binding holds, and the drop above reaps every spawn.
        let child = std::process::Command::new("/bin/sleep")
            .arg("120")
            .die_with_parent()
            .spawn()
            .unwrap();
        let pid = child.id();
        // The happy-path binding traverses the coordinator's real
        // bind proof (live incarnation, original pin, established
        // mapping, bracketed sightings) — never scripted. The
        // extend receipt activates roots exactly as in production
        // scenes; the bind below proves this domain's image.
        let mut coordinator =
            crate::discovery::engine::inventory_coordinator::InventoryCoordinator::new(
                crate::attach::Scope::Pid(pid),
                crate::discovery::hooks::HookRegistry::builtin(),
                Vec::new(),
                vec![],
                crate::discovery::caller_registry::OsProcessSource,
                crate::discovery::caller_registry::RegistryLimits::default_limits(),
            )
            .unwrap();
        coordinator.note_extend_receipt(
            &crate::attach::capture::ExtendReceipt {
                activated_roots: true,
                exec_coverage: Some(crate::attach::capture::ExecCoverage::scripted(domain, 0)),
                ..crate::attach::capture::ExtendReceipt::default()
            },
            crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
        );
        coordinator.set_semantic_binding_clock(bind_sight_clock);
        let mut identity = BindIdentity::default();
        let primary = genuine_bind(&mut coordinator, &mut identity, pid, &module, domain, image);
        let router = Self::route(domain, image);
        // Seal this fixture's attachment from its attested subset,
        // then re-attest a working subset for admissions from the
        // same authority: both envelopes are genuinely attested, so
        // admits and the sealed attachment share one domain without
        // ordering constraints.
        let attachment = crate::attach::seal_test_attachment(subset, domain, &pins);
        let prepared =
            crate::discovery::engine::inventory_coordinator::semantics::prepare_attested_subset(
                &mut engine,
                &[operator],
            );
        let subset = prepared.subset.expect("re-attested working subset");
        Self {
            _dir: dir,
            subset: Some(subset),
            coordinator,
            identity,
            primary,
            domain,
            image,
            router,
            functions,
            next_token: 0,
            attachment,
            child,
        }
    }

    /// The fixture's minted native domain: the Session-side
    /// native identity its admissions name.
    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }

    pub(crate) fn provider_path(&self) -> std::path::PathBuf {
        self._dir.path().join("provider.so")
    }

    pub(crate) fn endpoint_for(&self, name: &str) -> (u32, Endpoint) {
        self.functions[name]
    }

    pub(crate) fn admit_collected(&mut self, call: RoutedCall) -> AdmittedInstanceCall {
        self.admit_collected_for(call, None)
    }

    /// Admit against an existing genuinely bound caller, never a caller
    /// number supplied as proof. Used by the two-image raw-loss fixture.
    pub(crate) fn admit_collected_for(
        &mut self,
        call: RoutedCall,
        caller: Option<crate::discovery::caller_registry::CallerId>,
    ) -> AdmittedInstanceCall {
        self.next_token = self
            .next_token
            .max(call.position().expect("actual H0 position"));
        let evidence = CallEvidence::from_routed(call).expect("actual H0 joined call");
        admit_call_from_evidence(
            evidence,
            self.binding_for_collected(caller),
            self.subset.as_ref().expect("subset held"),
            CallStanding::Historical(InstanceReason::SemanticLoss),
            None,
        )
        .expect("actual collected call admits")
    }

    pub(crate) fn binding_for_collected(
        &self,
        caller: Option<crate::discovery::caller_registry::CallerId>,
    ) -> &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding {
        self.binding_for(caller.unwrap_or(self.primary))
    }

    pub(crate) fn bind_collected_image(
        &mut self,
        pid: u32,
        image: ImageIdentity,
    ) -> crate::discovery::caller_registry::CallerId {
        self.bind_extra(pid, self.domain, image)
    }

    /// The happy-path binding, genuinely bound: read back from the
    /// coordinator's stored proof.
    pub(crate) fn binding(
        &self,
    ) -> &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding {
        self.binding_for(self.primary)
    }

    /// Read back one genuinely bound caller.
    fn binding_for(
        &self,
        caller: crate::discovery::caller_registry::CallerId,
    ) -> &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding {
        self.coordinator
            .semantic_bindings()
            .get(caller)
            .expect("caller genuinely bound")
    }

    /// Genuinely bind one more caller through the same proof (for
    /// refusal crosses): any pid/domain/image, same module. The
    /// cross's domain/exec gets the same extend receipt the
    /// fixture's own domain got at construction, so the bind
    /// proof evaluates the cross's real naming.
    fn bind_extra(
        &mut self,
        pid: u32,
        domain: NativeDomainId,
        image: ImageIdentity,
    ) -> crate::discovery::caller_registry::CallerId {
        self.coordinator.note_extend_receipt(
            &crate::attach::capture::ExtendReceipt {
                activated_roots: true,
                exec_coverage: Some(crate::attach::capture::ExecCoverage::scripted(
                    domain,
                    image.exec_id,
                )),
                ..crate::attach::capture::ExtendReceipt::default()
            },
            crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
        );
        let module = self.binding().reference_single_provider_module().clone();
        genuine_bind(
            &mut self.coordinator,
            &mut self.identity,
            pid,
            &module,
            domain,
            image,
        )
    }

    fn route(domain: NativeDomainId, image: ImageIdentity) -> InstanceId {
        let mut router = InstanceRouter::new(domain, RouterLimits::default());
        router.observe_legacy(StableObservation {
            file_slot: 0,
            reading: EpochReading {
                cookie: image.task_cookie,
                local: 1,
                global: 0,
                fault: 0,
                record_flags: 0,
                sticky: 0,
            },
            ranges: vec![MapRange::new(0x7000_0000, 0x7000_3000, 0, true)],
            fence: 0,
        });
        let stamp = InstanceStamp {
            epoch: 1,
            file_slot_plus1: 1,
            flags: STAMP_VALID,
            ..InstanceStamp::default()
        };
        match router.route(CallFacts {
            token: 1,
            domain,
            image,
            entry: stamp,
            ret: stamp,
            ip: EntryIp::new(0x7000_1000),
            attached_offset: Some(0x1000),
        }) {
            Route::Joined(id) => id,
            other => panic!("fixture must route a real instance: {other:?}"),
        }
    }

    /// One real admission: routed evidence through the real
    /// descriptor/binding proofs, historical standing (no coverage
    /// needed for key binding).
    fn admit(&mut self) -> AdmittedInstanceCall {
        self.admit_session(SESSION)
    }

    /// One real admission for a chosen session word.
    fn admit_session(&mut self, session: u64) -> AdmittedInstanceCall {
        self.admit_session_function(session, "C_CreateObject")
    }

    /// One real admission for a chosen function: routed evidence
    /// against that function's plan slot, through the real
    /// descriptor/binding proofs.
    pub(crate) fn admit_function(&mut self, name: &str) -> AdmittedInstanceCall {
        self.admit_session_function(SESSION, name)
    }

    /// One real admission for a chosen session word and function.
    pub(crate) fn admit_session_function(
        &mut self,
        session: u64,
        name: &str,
    ) -> AdmittedInstanceCall {
        self.admit_shaped(session, name, 0, 0, Event::default().capture, FLAGS)
    }

    /// One real admission with explicit S1 evidence shape: return
    /// code, entry mechanism, capture vocabulary and call flags
    /// ride the routed event into the proved facts. Shared with H9
    /// tests, whose S1-varied streams need failed/query/Init-shaped
    /// admissions.
    pub(crate) fn admit_shaped(
        &mut self,
        session: u64,
        name: &str,
        rv: u64,
        mechanism: u64,
        capture: u32,
        call_flags: u64,
    ) -> AdmittedInstanceCall {
        let slot = self.functions[name].0;
        self.admit_original_event(
            name,
            Event {
                slot,
                session,
                slot_id: SLOT_ID,
                flags: call_flags,
                user_type: 1,
                rv,
                mechanism,
                capture,
                ts_ns: 100 + self.next_token + 1,
                image: self.image,
                ..Default::default()
            },
        )
    }

    /// The original Event is complete before routed admission. No
    /// admitted authority or private identity is rewritten afterward.
    pub(crate) fn admit_original_event(
        &mut self,
        name: &str,
        event: Event,
    ) -> AdmittedInstanceCall {
        let (slot, endpoint) = self.functions[name];
        assert_eq!(
            event.slot, slot,
            "native slot belongs to the attested function"
        );
        assert!(
            event.image == self.image,
            "original Event belongs to this image"
        );
        self.next_token += 1;
        let token = self.next_token;
        let stamp = InstanceStamp {
            epoch: 1,
            file_slot_plus1: 1,
            flags: STAMP_VALID,
            ..InstanceStamp::default()
        };
        let routed = RoutedCall::scripted(
            self.domain,
            crate::events::DecodedEventRecord {
                joint_resource: None,
                base: crate::semantic_capture::event_record_with_routing(event, stamp, 0x2200),
                object: None,
            },
            Route::Joined(self.router),
            Some(endpoint),
            Some(token),
        );
        let evidence = CallEvidence::from_routed(routed).expect("joined call converts to evidence");
        admit_call_from_evidence(
            evidence,
            self.binding(),
            self.subset.as_ref().expect("subset held"),
            CallStanding::Historical(InstanceReason::SemanticLoss),
            None,
        )
        .expect("scripted evidence admits")
    }

    pub(crate) fn h0_allocated_below(&self) -> u64 {
        self.next_token + 1
    }

    /// Move the attested subset out (for a semantic lane): the
    /// fixture keeps its binding/router for further admissions.
    fn take_subset(&mut self) -> AttestedSubset {
        self.subset.take().expect("subset held")
    }

    /// This fixture's sealed attachment: sealed from its attested
    /// subset at construction (a working subset was re-attested
    /// for admissions), so admits and sealing share one domain
    /// without ordering constraints.
    pub(crate) fn attachment(&self) -> &crate::attach::AttachedSemanticSet {
        &self.attachment
    }
}

fn original_for_validated_begin(begin: &ValidatedJournalBegin) -> Event {
    Event {
        ts_ns: begin.entry_ns() + 100,
        duration_ns: 100,
        pid_tgid: begin.pid_tgid(),
        session: begin.session_word(),
        slot_id: begin.slot_id(),
        mechanism: begin.entry_mechanism(),
        flags: begin.call_flags(),
        slot: begin.slot(),
        user_type: begin.user_type(),
        capture: begin.capture(),
        image: ImageIdentity {
            task_cookie: begin.image_cookie(),
            exec_id: begin.image_exec(),
        },
        ..Event::default()
    }
}

/// One full journal scene: adapter, model, frozen table and H3
/// attestation for one image.
struct Scene {
    adapter: JournalAdapter,
    model: ObjectSemantics,
    descriptors:
        [p11scope_ebpf_common::object_wire::ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
    fixture: AttestationFixture,
    /// The Session's retained EVENTS domain (fd-backed in
    /// production): the drain-side producer behind every drain
    /// grant this scene mints. One Session retains one domain.
    retained_events: crate::events::EventsDomain,
    pending_claims: VecDeque<(String, u64)>,
    paired_admissions: BTreeMap<u64, u64>,
}

impl Scene {
    fn new(image: ImageIdentity) -> Self {
        Self::new_with_limits(image, JournalLimits::policy())
    }

    fn new_with_limits(image: ImageIdentity, limits: JournalLimits) -> Self {
        let descriptors = publish_object_descriptors();
        assert!(verify_object_descriptors(&descriptors));
        let mut scene = Self {
            adapter: JournalAdapter::new(limits),
            model: ObjectSemantics::new(),
            descriptors,
            fixture: AttestationFixture::new(image),
            retained_events: crate::events::EventsDomain::test_standin(7),
            pending_claims: VecDeque::new(),
            paired_admissions: BTreeMap::new(),
        };
        // The Session sealed before journal work: the adapter
        // starts under the observed closure.
        scene.install_observed_closure();
        scene
    }

    fn attest(&mut self) -> JournalDomainProof {
        self.attest_session_function(SESSION, "C_CreateObject")
    }

    /// This scene's sealed attachment: the closure generation's
    /// observed source for installs, grants and audits.
    fn attachment(&self) -> &crate::attach::AttachedSemanticSet {
        self.fixture.attachment()
    }

    /// The observed closure generation all scene seals run under.
    fn closure_generation(&self) -> u64 {
        self.attachment().generation()
    }

    /// Install the observed closure grant: every seal helper runs
    /// under the sealed attachment's generation, never a supplied
    /// integer. Best-effort (a newer installed generation stays:
    /// stale-closure tests rely on the refusal that follows).
    fn install_observed_closure(&mut self) {
        let grant = SessionClosureGrant::observe(self.attachment());
        let _ = self.adapter.install_closure_grant(&grant);
    }

    /// Attest `n` admissions for one key: every staged call needs
    /// its H3 admission claim, and counts accumulate per
    /// fingerprint. Each admission carries a distinct H0 token.
    fn attest_calls(&mut self, n: usize) -> JournalDomainProof {
        assert!(n > 0, "attest at least one call");
        let mut proof = self.attest();
        for _ in 1..n {
            proof = self.attest();
        }
        proof
    }

    /// Attest one admission for a chosen function: the staged
    /// call's H3-routed return for that function's fingerprint.
    fn attest_function(&mut self, name: &str) -> JournalDomainProof {
        self.attest_session_function(SESSION, name)
    }

    /// Attest `n` admissions for a chosen function.
    fn attest_function_n(&mut self, name: &str, n: usize) -> JournalDomainProof {
        assert!(n > 0, "attest at least one call");
        let mut proof = self.attest_function(name);
        for _ in 1..n {
            proof = self.attest_function(name);
        }
        proof
    }

    /// Attest one admission for a chosen session word and function.
    fn attest_session_function(&mut self, session: u64, name: &str) -> JournalDomainProof {
        // Bind the key separately from the paired physical invocation.
        // Zero-duration binding grants no journal call claim.
        let admitted = self.fixture.admit_session_function(session, name);
        let proof = self.adapter.attest_key(&admitted).expect("key attests");
        self.pending_claims.push_back((name.into(), session));
        proof
    }

    /// Build paired original inputs before normal routed admission.
    /// H8 algorithm fixtures deliberately substitute the I/O here;
    /// this is not the N1a production-ingress acceptance driver.
    fn prepare_claims(&mut self) {
        let image = (self.fixture.image.task_cookie, self.fixture.image.exec_id);
        if self.adapter.is_tainted(image) {
            return;
        }
        let mut inputs: Vec<(u64, u32, Event)> = self
            .adapter
            .open
            .values()
            .filter(|entry| entry.image == image && entry.converted_ticket.is_none())
            .map(|entry| {
                let event = entry
                    .end
                    .map(|end| end.end.payload_base().event)
                    .unwrap_or_else(|| original_for_validated_begin(&entry.begin));
                (entry.begin_ordinal, entry.function, event)
            })
            .collect();
        inputs.extend(
            self.adapter
                .refused
                .iter()
                .filter(|entry| entry.image == image)
                .map(|entry| {
                    (
                        entry.cut,
                        entry.function,
                        Event {
                            ts_ns: entry.entry_ns + 100,
                            duration_ns: 100,
                            pid_tgid: entry.pid_tgid,
                            session: entry.session,
                            slot_id: entry.slot_id,
                            mechanism: entry.mechanism,
                            flags: entry.flags,
                            slot: entry.slot,
                            user_type: entry.user_type,
                            capture: entry.capture,
                            image: ImageIdentity {
                                task_cookie: image.0,
                                exec_id: image.1,
                            },
                            ..Event::default()
                        },
                    )
                }),
        );
        self.admit_paired_inputs(inputs);
    }

    fn admit_paired_inputs(&mut self, mut inputs: Vec<(u64, u32, Event)>) {
        inputs.sort_by_key(|input| input.0);
        for (cut, function, event) in inputs {
            if self.paired_admissions.contains_key(&cut) {
                continue;
            }
            let Some(index) = self.pending_claims.iter().position(|(name, session)| {
                function_id(name) == function && *session == event.session
            }) else {
                continue;
            };
            let (name, _) = self
                .pending_claims
                .remove(index)
                .expect("selected fixture input");
            let admitted = self.fixture.admit_original_event(&name, event);
            self.adapter
                .attest_key(&admitted)
                .expect("paired input admits");
            self.paired_admissions.insert(cut, admitted.h0_ordinal());
        }
    }

    /// Explicit scripted wire inputs are paired before routed H0
    /// admission and collection. This is an algorithm/drain fixture,
    /// not the outstanding N1a production single-cursor driver.
    fn prepare_record_claims(&mut self, records: &[Vec<u8>]) {
        let decoded: Vec<_> = records
            .iter()
            .enumerate()
            .filter_map(|(index, bytes)| {
                decode_journal_record(bytes, &self.descriptors)
                    .map(|record| (self.adapter.consumed_through + index as u64 + 1, record))
            })
            .collect();
        let inputs = decoded
            .iter()
            .filter_map(|(cut, record)| {
                let JournalRecord::Begin(begin) = record else {
                    return None;
                };
                if (begin.image_cookie(), begin.image_exec())
                    != (self.fixture.image.task_cookie, self.fixture.image.exec_id)
                {
                    return None;
                }
                let event = decoded
                    .iter()
                    .find_map(|(_, record)| {
                        let JournalRecord::End(end) = record else {
                            return None;
                        };
                        (end.thread() == begin.thread() && end.sequence() == begin.sequence())
                            .then(|| end.payload_base().event)
                    })
                    .unwrap_or_else(|| original_for_validated_begin(begin));
                Some((*cut, begin.descriptor() - 1, event))
            })
            .collect();
        self.admit_paired_inputs(inputs);
    }

    fn admit_other_end(
        &mut self,
        other: &mut AttestationFixture,
        name: &str,
        end: &[u8],
    ) -> JournalDomainProof {
        let JournalRecord::End(end) = decode_journal_record(end, &self.descriptors).unwrap() else {
            panic!("paired END")
        };
        // These algorithm fixtures model one H0 allocator across
        // two admitted callers. Advance the input allocator before
        // normal admission; no admitted identity is rewritten.
        other.next_token = other.next_token.max(self.fixture.next_token);
        let admitted = other.admit_original_event(name, end.payload_base().event);
        self.fixture.next_token = other.next_token;
        self.adapter
            .attest_key(&admitted)
            .expect("paired sibling return attests")
    }

    /// This scene's retained drain producers: its fixture's
    /// minted native domain plus its retained test EVENTS domain.
    fn producers(&self) -> crate::attach::SessionDrainProducers {
        crate::attach::SessionDrainProducers::test_pair(
            self.fixture.domain(),
            self.retained_events.clone(),
        )
    }

    /// Mint the Session's drain↔domain association from its own
    /// retained producer pair plus an admission. The joint tick
    /// calls the same mint in production.
    fn mint_drain_grant(&mut self) -> SessionDrainGrant {
        let admitted = self.fixture.admit();
        SessionDrainGrant::observe(&self.producers(), &admitted)
            .expect("the scene's own admission mints")
    }

    /// Session authority binds this scene's retained drain to the
    /// attested native domain, before any collection: the joint
    /// tick's bind step. The domain must have attested first.
    fn bind_session_drain(&mut self) {
        let grant = self.mint_drain_grant();
        self.adapter
            .bind_session_drain(&grant)
            .expect("session drain binds");
    }

    fn ingest(&mut self, bytes: &[u8]) -> JournalDisposition {
        use p11scope_ebpf_common::object_journal::decode_journal_record;
        let record = decode_journal_record(bytes, &self.descriptors).expect("test bytes decode");
        self.adapter.ingest_any(JournalIngestItem::Journal(record))
    }

    fn ingest_ordinary(&mut self, event: Event) -> JournalDisposition {
        let decoded = crate::events::DecodedEventRecord {
            joint_resource: None,
            base: crate::semantic_capture::event_record_with_routing(
                event,
                InstanceStamp::default(),
                0,
            ),
            object: None,
        };
        self.adapter
            .ingest_any(JournalIngestItem::Ordinary(decoded))
    }

    /// Lower-level ordinal/chain algorithm input only. The actual H0
    /// admission/cut acceptance is exercised by the retained-birth rig.
    fn ingest_algorithm_quiet(&mut self, event: Event) -> JournalDisposition {
        let decoded = crate::events::DecodedEventRecord {
            joint_resource: None,
            base: crate::semantic_capture::event_record_with_routing(
                event,
                InstanceStamp::default(),
                0,
            ),
            object: None,
        };
        self.adapter
            .ingest_any_from_raw(JournalIngestItem::Ordinary(decoded), None, true)
    }

    fn audit(&mut self) -> JournalAuditReceipt {
        self.prepare_claims();
        JournalAuditReceipt::scripted(
            7,
            7,
            None,
            0,
            H3DispositionEvidence::scripted_clean(self.fixture.next_token),
            self.closure_generation(),
        )
    }

    fn seal(&mut self, bootstrap: &BootstrapReceipt) -> Result<SealSuccess, SealFailure> {
        self.install_observed_closure();
        let frontier = self.adapter.consumed_frontier();
        let audit = self.audit();
        let fresh = SessionBirthEvidence::scripted_for_receipt(bootstrap);
        self.seal_explicit(&audit, bootstrap, frontier, fresh)
    }

    /// One seal under an explicit fault epoch: for post-void
    /// resumptions, whose cumulative baseline advanced past the
    /// default steady epoch.
    fn seal_at(
        &mut self,
        bootstrap: &BootstrapReceipt,
        epoch: u64,
    ) -> Result<SealSuccess, SealFailure> {
        self.install_observed_closure();
        self.prepare_claims();
        let frontier = self.adapter.consumed_frontier();
        let audit = JournalAuditReceipt::scripted(
            epoch,
            epoch,
            None,
            0,
            H3DispositionEvidence::scripted_clean(self.fixture.next_token),
            self.closure_generation(),
        );
        let fresh = SessionBirthEvidence::scripted_for_receipt(bootstrap);
        self.seal_explicit(&audit, bootstrap, frontier, fresh)
    }

    /// One seal against an explicit audit: the seal-time native
    /// cell reads the audited epoch (a steady collection), so only
    /// the audit's own evidence decides. Tests pinning seal-time
    /// moves call the adapter directly with their own cell.
    fn seal_explicit(
        &mut self,
        audit: &JournalAuditReceipt,
        bootstrap: &BootstrapReceipt,
        frontier: ConsumptionOrdinal,
        fresh: SessionBirthEvidence,
    ) -> Result<SealSuccess, SealFailure> {
        self.install_observed_closure();
        self.prepare_claims();
        let cell = ScriptedFaultCell::steady(audit.fault_after);
        let mut births = ScriptedBirthSource::once(fresh);
        self.adapter.seal(
            &mut self.model,
            audit,
            bootstrap,
            frontier,
            &mut births,
            &cell,
        )
    }

    fn bootstrap(&self, proof: JournalDomainProof, birth_cut: u64) -> BootstrapReceipt {
        BootstrapReceipt::scripted(
            proof,
            BirthKind::ExecMarker,
            birth_cut,
            self.closure_generation(),
        )
    }

    /// One production collection over scripted ring bytes: the real
    /// dispatch poll, real decode, real malformed accounting and the
    /// scripted fault cell. Binds the scene drain first (the joint
    /// tick's bind step; idempotent across collections). The drain
    /// runs over this scene's own retained EVENTS identity.
    fn collect_records(
        &mut self,
        records: Vec<Vec<u8>>,
        fault: &impl FaultEpoch,
    ) -> JournalCollection {
        self.bind_session_drain();
        self.prepare_record_claims(&records);
        let bound = records.len();
        let mut drain = crate::events::EventDrain::over_test_domain(
            crate::events::ScriptedRecords::records(records, bound),
            self.retained_events.id(),
        );
        self.adapter.collect_from_drain(
            &mut drain,
            &self.descriptors,
            Some(bound),
            fault,
            self.fixture.h0_allocated_below(),
        )
    }

    /// One seal from a real collection: H3 disposition covers the
    /// consumed frontier, closure observed from the attachment.
    fn seal_collected(
        &mut self,
        bootstrap: &BootstrapReceipt,
        collection: &JournalCollection,
    ) -> Result<SealSuccess, SealFailure> {
        let h3 = H3DispositionEvidence::scripted_clean(self.fixture.next_token);
        let mut source = ScriptedH3Source::once(h3);
        let audit =
            JournalAuditReceipt::collect(collection, &mut source, self.closure_generation());
        let frontier = self.adapter.consumed_frontier();
        let fresh = SessionBirthEvidence::scripted_for_receipt(bootstrap);
        self.seal_explicit(&audit, bootstrap, frontier, fresh)
    }

    /// One bounded dispatch drain to a stop: the real proven-Q poll
    /// with both consumers ingesting in delivery order.
    fn drain_bounded_to<S: crate::events::BoundedRecordSource>(
        &mut self,
        drain: &mut crate::events::EventDrain<S>,
        stop: usize,
    ) -> anyhow::Result<(bool, bool)> {
        let staged = std::cell::RefCell::new(Vec::new());
        let outcome = crate::events::poll_dispatched_records_to_position(
            drain,
            stop,
            None,
            &self.descriptors,
            |decoded| {
                staged
                    .borrow_mut()
                    .push(JournalIngestItem::Ordinary(decoded));
                std::ops::ControlFlow::Continue(())
            },
            |record| {
                staged.borrow_mut().push(JournalIngestItem::Journal(record));
                std::ops::ControlFlow::Continue(())
            },
        )?;
        for item in staged.take() {
            self.adapter.ingest_any(item);
        }
        Ok(outcome)
    }
}

/// The scripted equivalent of the session's mmapable fault cell:
/// steady, sequenced (for mid-tick changes) or failing reads, with
/// the production saturation rule mirrored exactly.
struct ScriptedFaultCell {
    values: Vec<u64>,
    at: std::cell::Cell<usize>,
    fail: bool,
}

impl ScriptedFaultCell {
    fn steady(epoch: u64) -> Self {
        Self {
            values: vec![epoch],
            at: std::cell::Cell::new(0),
            fail: false,
        }
    }

    fn sequence(values: Vec<u64>) -> Self {
        Self {
            values,
            at: std::cell::Cell::new(0),
            fail: false,
        }
    }

    fn failing() -> Self {
        Self {
            values: vec![0],
            at: std::cell::Cell::new(0),
            fail: true,
        }
    }
}

impl FaultEpoch for ScriptedFaultCell {
    fn fault_epoch(&self) -> Result<u64, FaultReadError> {
        if self.fail {
            return Err(FaultReadError::Unreadable);
        }
        let index = self.at.get().min(self.values.len() - 1);
        self.at.set(self.at.get() + 1);
        let epoch = self.values[index];
        if epoch > u64::from(u32::MAX) {
            return Err(FaultReadError::Saturated);
        }
        Ok(epoch)
    }
}

/// A scripted ring that goes BUSY on schedule through the real reader
/// seams: `busy_after` injects one live-path stall (the poll ends with
/// the cursor held, like Aya's BUSY skip) after that many records,
/// and `pending_before` injects that many bounded-path Pending
/// outcomes before items flow.
struct BusyScript {
    queue: std::collections::VecDeque<Vec<u8>>,
    taken: usize,
    busy_after: Option<usize>,
    busy_done: bool,
    pending_before: usize,
    discarded: u64,
    /// (taken count, bump): when `taken` reaches the count mid-poll
    /// the reader reports the bump as freshly consumed discards,
    /// modelling the Aya reader's counting consume.
    discard_bump: Option<(usize, u64)>,
    discard_bumped: bool,
}

impl BusyScript {
    fn new(records: Vec<Vec<u8>>) -> Self {
        Self {
            queue: records.into(),
            taken: 0,
            busy_after: None,
            busy_done: false,
            pending_before: 0,
            discarded: 0,
            discard_bump: None,
            discard_bumped: false,
        }
    }
}

impl crate::events::RecordSource for BusyScript {
    fn next_record(&mut self) -> Option<impl std::ops::Deref<Target = [u8]> + '_> {
        if !self.busy_done && self.busy_after == Some(self.taken) {
            self.busy_done = true;
            return None;
        }
        let item = self.queue.pop_front()?;
        self.taken += 1;
        if !self.discard_bumped
            && let Some((at, bump)) = self.discard_bump
            && at == self.taken
        {
            self.discard_bumped = true;
            self.discarded += bump;
        }
        Some(item)
    }

    fn discarded(&self) -> u64 {
        self.discarded
    }
}

impl crate::events::BoundedRecordSource for BusyScript {
    fn positions(&self) -> aya::maps::ring_buf::RingBufPositions {
        aya::maps::ring_buf::RingBufPositions {
            consumer: self.taken * 8,
            producer: (self.taken + self.queue.len()) * 8,
            capacity: 4096,
        }
    }

    fn consumer(&self) -> usize {
        self.taken * 8
    }

    fn bounded_record(
        &mut self,
        stop: usize,
    ) -> anyhow::Result<crate::events::BoundedRecord<impl std::ops::Deref<Target = [u8]> + '_>>
    {
        if self.pending_before > 0 {
            self.pending_before -= 1;
            return Ok(crate::events::BoundedRecord::Pending);
        }
        if self.taken * 8 == stop {
            return Ok(crate::events::BoundedRecord::Reached);
        }
        match self.queue.pop_front() {
            Some(item) => {
                self.taken += 1;
                Ok(crate::events::BoundedRecord::Item(item))
            }
            None => Ok(crate::events::BoundedRecord::Pending),
        }
    }
}

fn image_default() -> ImageIdentity {
    ImageIdentity {
        task_cookie: COOKIE,
        exec_id: EXEC,
    }
}

/// Test-only H3 seal verdict for coordinator drop twins: seal one
/// attested begin/end pair against caller-supplied H3 evidence at
/// the given H0 watermark and report the typed outcome: the seal
/// gap, the H3-loss acknowledgement, the void fence, and the
/// per-key degrade delta (`OutcomeLost` model gaps added by this
/// seal). Both below-watermark outcomes refuse, so the helper
/// always returns a failure tuple; a sealing receipt is a twin
/// bug, never a pass.
pub(crate) fn seal_h3_verdict_for_test(
    h3: H3DispositionEvidence,
    h0_below: u64,
) -> (JournalGap, Option<u64>, Option<u64>, u64) {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let before = scene.model.project().gap(super::ObjectGap::OutcomeLost);
    let audit =
        JournalAuditReceipt::scripted_h0(7, 7, None, 0, h3, scene.closure_generation(), h0_below);
    let failure = scene
        .seal_explicit(
            &audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("H3 evidence below the watermark refuses the seal");
    let degraded = scene.model.project().gap(super::ObjectGap::OutcomeLost) - before;
    (failure.gap, failure.h3_voided, failure.fence, degraded)
}

#[test]
fn object_journal_neutral_vocabulary_is_finite() {
    // Exactly the 41 frozen names, distinct and in plan order.
    assert_eq!(NEUTRAL_S1_FUNCTIONS.len(), 41);
    let mut sorted = NEUTRAL_S1_FUNCTIONS;
    sorted.sort_unstable();
    for pair in sorted.windows(2) {
        assert_ne!(pair[0], pair[1], "neutral names are distinct");
    }
    assert_eq!(NEUTRAL_S1_FUNCTIONS[0], "C_DigestInit");
    assert_eq!(NEUTRAL_S1_FUNCTIONS[40], "C_VerifySignatureFinal");

    for name in NEUTRAL_S1_FUNCTIONS {
        // Exact accepted catalog/descriptor agreement for every name.
        let id = crate::kinds::function_id(name)
            .unwrap_or_else(|| panic!("{name} resolves in the catalog"));
        assert!(
            crate::kinds::descriptor(name).is_some(),
            "{name} has an accepted capture descriptor"
        );
        // No object row: object descriptors retain precedence, so no
        // neutral name may collide with the object policy.
        assert!(
            crate::kinds::object_descriptor(name).is_none(),
            "{name} carries no object descriptor"
        );
        assert!(is_neutral_function(id), "{name} classifies neutral");
    }

    // Prefix-similar and neighboring functions are not neutral by
    // analogy: key-bearing Inits (object), DigestKey (object), Find
    // lifecycle, token init, wrap and message-Init neighbors.
    for name in [
        "C_SignInit",
        "C_SignRecoverInit",
        "C_VerifyInit",
        "C_VerifyRecoverInit",
        "C_EncryptInit",
        "C_DecryptInit",
        "C_MessageSignInit",
        "C_MessageVerifyInit",
        "C_VerifySignatureInit",
        "C_DigestKey",
        "C_FindObjectsInit",
        "C_FindObjects",
        "C_InitToken",
        "C_WrapKey",
        "C_UnwrapKey",
        "C_DeriveKey",
        "C_OpenSession",
        "C_CloseSession",
        "C_Login",
        "C_GetInfo",
        "C_GetFunctionList",
        "C_GenerateRandom",
        "C_SeedRandom",
    ] {
        let id = crate::kinds::function_id(name)
            .unwrap_or_else(|| panic!("{name} resolves in the catalog"));
        assert!(!is_neutral_function(id), "{name} is not neutral");
    }
    // Unknown ordinals are not neutral.
    assert!(!is_neutral_function(u32::MAX));
    assert!(!is_neutral_function(10_000));

    // Object precedence is structural: every object-policy function
    // classifies through the object arm first (checked again by the
    // model's classifier test), so neutral membership can never shadow
    // a key-bearing call.
    for name in [
        "C_CreateObject",
        "C_DestroyObject",
        "C_GetAttributeValue",
        "C_SetAttributeValue",
        "C_SignInit",
        "C_DigestKey",
    ] {
        let id = crate::kinds::function_id(name).expect("catalog");
        assert!(
            p11scope_ebpf_common::object_policy::object_descriptor(id).is_some(),
            "{name} keeps its object row"
        );
        assert!(!is_neutral_function(id));
    }
}

#[test]
fn abandonment_disposable_reads_are_pure_object_reads() {
    // Fix7: per-call abandonment disposal covers neutral S1 plus
    // exactly three pure-read object calls. Each read keeps its
    // object row (query actions only), stays modeled and
    // non-neutral; operation-establishing, operation-feeding,
    // operation-importing and mutating calls never dispose.
    use p11scope_ebpf_common::object_policy::ObjectAction;

    assert_eq!(DISPOSABLE_ABANDONMENT_READS.len(), 3);
    let mut sorted = DISPOSABLE_ABANDONMENT_READS;
    sorted.sort_unstable();
    for pair in sorted.windows(2) {
        assert_ne!(pair[0], pair[1], "disposable reads are distinct");
    }
    for (name, action) in [
        ("C_GetAttributeValue", ObjectAction::GetAttributes),
        ("C_GetObjectSize", ObjectAction::Access),
        ("C_WrapKey", ObjectAction::Access),
    ] {
        let id = crate::kinds::function_id(name).expect("catalog");
        let descriptor = crate::kinds::object_descriptor(name).expect("object row");
        assert_eq!(descriptor.action, action, "{name} keeps its query action");
        assert!(
            crate::semantics_objects::state::is_modeled_function(id),
            "{name} stays modeled"
        );
        assert!(!is_neutral_function(id), "{name} stays non-neutral");
        assert!(
            abandonment_disposes_per_call(id),
            "{name} disposes per-call"
        );
    }
    // Neutral members still dispose through the same predicate.
    let sign = crate::kinds::function_id("C_Sign").expect("catalog");
    assert!(abandonment_disposes_per_call(sign));
    // Operation-establishing, operation-feeding,
    // operation-importing and mutating calls keep dooming.
    for name in [
        "C_SignInit",
        "C_EncryptInit",
        "C_DigestKey",
        "C_SetOperationState",
        "C_CreateObject",
        "C_DestroyObject",
        "C_CopyObject",
        "C_SetAttributeValue",
        "C_GenerateKey",
        "C_UnwrapKey",
        "C_DeriveKey",
        "C_FindObjects",
        "C_OpenSession",
        "C_Login",
    ] {
        let id = crate::kinds::function_id(name).expect("catalog");
        assert!(
            !abandonment_disposes_per_call(id),
            "{name} keeps whole-key doom"
        );
    }
    assert!(!abandonment_disposes_per_call(u32::MAX));
    assert!(!abandonment_disposes_per_call(10_000));
}

#[test]
fn object_journal_abandon_reason_matrix_is_finite() {
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_REASON_ABI_REFUSED, JOURNAL_REASON_ENTRY_COLLISION, JOURNAL_REASON_EXEC_EXIT,
        JOURNAL_REASON_IDENTITY_REFUSED, JOURNAL_REASON_INSERT_FAILED,
        JOURNAL_REASON_PARTIAL_TRANSACTION, JOURNAL_REASON_SCOPE_LOST, JOURNAL_REASON_STOP_CLEANUP,
        JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
    };
    // Eight unbounded reasons, one bounded-witness candidate, in frozen
    // code order; every code has a finite wire label.
    let unbounded = [
        (JOURNAL_REASON_ENTRY_COLLISION, 1u32),
        (JOURNAL_REASON_INSERT_FAILED, 2),
        (JOURNAL_REASON_SCOPE_LOST, 3),
        (JOURNAL_REASON_ABI_REFUSED, 4),
        (JOURNAL_REASON_IDENTITY_REFUSED, 5),
        (JOURNAL_REASON_EXEC_EXIT, 6),
        (JOURNAL_REASON_STOP_CLEANUP, 7),
        (JOURNAL_REASON_PARTIAL_TRANSACTION, 8),
    ];
    for (code, expected) in unbounded {
        assert_eq!(code, expected);
        assert_eq!(
            abandon_disposition(code),
            Some(AbandonDisposition::UnboundedInvalidation)
        );
        assert!(
            p11scope_ebpf_common::object_journal::reason_name(code).is_some(),
            "reason {code} has a finite label"
        );
    }
    assert_eq!(JOURNAL_REASON_SYNC_RETURN_RESULT_LOST, 9);
    assert_eq!(
        abandon_disposition(JOURNAL_REASON_SYNC_RETURN_RESULT_LOST),
        Some(AbandonDisposition::BoundedWitnessCandidate)
    );
    // Unknown codes have neither disposition nor label.
    for code in [0u32, 10, 99, u32::MAX] {
        assert_eq!(abandon_disposition(code), None);
        assert_eq!(
            p11scope_ebpf_common::object_journal::reason_name(code),
            None
        );
    }
}

const RV_FAILED: u64 = 0x07;

fn rv_pending() -> u64 {
    pkcs11_types::CkRv::PENDING.0
}

fn has_effect(effects: &ObjectEffects, want: &str) -> bool {
    effects.effects.iter().any(|effect| match effect {
        ObjectEffect::Created { .. } => want == "created",
        ObjectEffect::Referenced { .. } => want == "referenced",
        ObjectEffect::FirstObserved { .. } => want == "first-observed",
        ObjectEffect::Destroyed { .. } => want == "destroyed",
        ObjectEffect::Retired { .. } => want == "retired",
        ObjectEffect::Unresolved { .. } => want == "unresolved",
        ObjectEffect::Gap { .. } => want == "gap",
        _ => false,
    })
}

#[test]
fn object_journal_start_terminal_matrix() {
    use p11scope_ebpf_common::object_journal::JOURNAL_BEGIN_NO_END;
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_CREATE, OBJECT_ACTION_DESTROY};

    // Healthy creation through real admission, decode, ingest and seal.
    {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
        assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
        let bootstrap = scene.bootstrap(proof, 0);
        let success = scene.seal(&bootstrap).expect("healthy seal passes");
        assert_eq!(success.prefix.settled().len(), 1);
        assert!(success.prefix.open_keys().is_empty());
        assert!(has_effect(&success.effects, "created"));
        assert_eq!(scene.model.project().objects.len(), 1);
    }

    // Creation then destruction of the minted handle settles both.
    {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        scene.attest_function("C_DestroyObject");
        let create = function_id("C_CreateObject");
        let destroy = function_id("C_DestroyObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
        let mut kill = begin_bytes(1, 2, destroy, 0);
        put_u64(&mut kill, 88, 0x9090_9090_9090_9090);
        kill[126] = 1;
        scene.ingest(&kill);
        scene.ingest(&end_bytes(&kill, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 60));
        let bootstrap = scene.bootstrap(proof, 0);
        let success = scene.seal(&bootstrap).expect("create+destroy seal passes");
        assert!(has_effect(&success.effects, "created"));
        assert!(has_effect(&success.effects, "destroyed"));
        let objects = &scene.model.project().objects;
        assert_eq!(objects.len(), 1);
        assert_eq!(
            objects[0].lifetime,
            crate::semantics_objects::Lifetime::Destroyed
        );
    }

    // A neutral call seals through the absent-tail path with no
    // object effect: ordering only.
    {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest_function("C_Sign");
        let sign = function_id("C_Sign");
        let begin = begin_bytes(1, 1, sign, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        assert_eq!(
            scene.ingest(&end_bytes_absent(&begin, 0, ENTRY_NS + 50)),
            JournalDisposition::EndStaged
        );
        let bootstrap = scene.bootstrap(proof, 0);
        let success = scene.seal(&bootstrap).expect("neutral seal passes");
        assert_eq!(success.prefix.settled().len(), 1);
        assert!(success.prefix.open_keys().is_empty());
        assert!(!has_effect(&success.effects, "created"));
        assert!(!has_effect(&success.effects, "referenced"));
        assert!(!has_effect(&success.effects, "destroyed"));
        assert!(scene.model.project().objects.is_empty());
    }

    // Failed and pending terminals settle without creating objects.
    for rv in [RV_FAILED, rv_pending()] {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, rv, ENTRY_NS + 50));
        let bootstrap = scene.bootstrap(proof, 0);
        let success = scene.seal(&bootstrap).expect("error seal passes");
        assert!(!has_effect(&success.effects, "created"));
        assert!(scene.model.project().objects.is_empty());
    }

    // Terminal before BEGIN invalidates; re-ingest never double-admits.
    {
        let mut scene = Scene::new(image_default());
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
        assert_eq!(
            scene.ingest(&end),
            JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
        );
        // The image is tainted: attestation refuses and ingest refuses.
        let admitted = scene.fixture.admit();
        assert_eq!(
            scene.adapter.attest_key(&admitted),
            Err(AttestationRefusal::ImageTainted)
        );
        assert_eq!(scene.ingest(&begin), JournalDisposition::Refused);
    }

    // Duplicate BEGIN, duplicate END and NO_END completion contradict.
    {
        let mut scene = Scene::new(image_default());
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        assert_eq!(
            scene.ingest(&begin),
            JournalDisposition::Contradiction(JournalContradiction::DuplicateBegin)
        );
    }
    {
        let mut scene = Scene::new(image_default());
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
        assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
        assert_eq!(
            scene.ingest(&end),
            JournalDisposition::Contradiction(JournalContradiction::DuplicateTerminal)
        );
    }
    {
        let mut scene = Scene::new(image_default());
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, JOURNAL_BEGIN_NO_END);
        scene.ingest(&begin);
        let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
        assert_eq!(
            scene.ingest(&end),
            JournalDisposition::Contradiction(JournalContradiction::NoEndCompleted)
        );
    }

    // Sequence regression contradicts, including across a sealed
    // frontier: floors never reset.
    {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let first = begin_bytes(1, 5, create, 0);
        scene.ingest(&first);
        let bootstrap = scene.bootstrap(proof, 0);
        scene.seal(&bootstrap).expect("first seal passes");
        let regressed = begin_bytes(1, 3, create, 0);
        assert_eq!(
            scene.ingest(&regressed),
            JournalDisposition::Contradiction(JournalContradiction::SequenceRegression)
        );
    }
}

#[test]
fn object_journal_abandon_unbounded_invalidates_scope() {
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_REASON_ENTRY_COLLISION, JOURNAL_REASON_EXEC_EXIT, JOURNAL_REASON_IDENTITY_REFUSED,
    };
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // A nested same-slot call abandons the outer START; the outer
    // provider frame resumes and another thread uses a colliding
    // handle. No terminal, rescan or rebootstrap recovers the
    // incarnation's object proof.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let outer = begin_bytes(1, 1, create, 0);
    let inner = begin_bytes(1, 2, create, 0);
    assert_eq!(scene.ingest(&outer), JournalDisposition::BeginAdmitted);
    assert_eq!(scene.ingest(&inner), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("unbounded abandon refuses the seal");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    // The refusal reports its invalidation; nothing is swallowed.
    assert!(has_effect(&failure.effects, "gap"));
    assert!(scene.model.project().objects.is_empty());

    // No rebootstrap while the image is still clean: a fresh birth
    // cut still meets the refused key.
    let readmitted = scene.fixture.admit();
    let reproof = scene.adapter.attest_key(&readmitted).expect("key rebinds");
    let rebootstrap = scene.bootstrap(reproof, scene.adapter.consumed_through);
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let retry = scene
        .seal_explicit(
            &audit,
            &rebootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&rebootstrap),
        )
        .expect_err("refused key never reseals");
    assert_eq!(retry.gap, JournalGap::DomainTainted);
    // The outer provider frame resumes with a late END: terminal
    // before BEGIN on disposed custody, never a completion.
    let late = end_bytes(&outer, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 90);
    assert_eq!(
        scene.ingest(&late),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    // The image is now tainted too: re-attestation refuses, and another
    // thread's colliding handle use meets refused custody.
    let readmitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&readmitted),
        Err(AttestationRefusal::ImageTainted)
    );
    let colliding = begin_bytes(2, 1, create, 0);
    assert_eq!(scene.ingest(&colliding), JournalDisposition::Refused);
    assert!(scene.model.project().objects.is_empty());
    assert!(scene.model.project().gap(super::ObjectGap::Loss) >= 1);

    // Every other unbounded reason refuses identically.
    for reason in [
        JOURNAL_REASON_ENTRY_COLLISION,
        2,
        3,
        4,
        JOURNAL_REASON_IDENTITY_REFUSED,
        JOURNAL_REASON_EXEC_EXIT,
        7,
        8,
    ] {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&abandon_bytes(1, 1, reason, (COOKIE, EXEC)));
        let bootstrap = scene.bootstrap(proof, 0);
        let failure = scene
            .seal(&bootstrap)
            .expect_err("unbounded reason refuses the seal");
        assert_eq!(failure.gap, JournalGap::DomainTainted, "reason {reason}");
        assert!(scene.model.project().objects.is_empty());
    }

    // Stop with a held call invalidates and refuses; the provider's
    // late terminal meets a stopped adapter, never a rebootstrap.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let held = begin_bytes(1, 1, create, 0);
    scene.ingest(&held);
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("open call seals listed");
    assert_eq!(success.prefix.open_keys().len(), 1);
    let stopped = scene.adapter.stop(&mut scene.model);
    assert!(has_effect(&stopped, "gap") || scene.model.project().gap(super::ObjectGap::Loss) >= 1);
    let late = end_bytes(&held, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 90);
    assert_eq!(scene.ingest(&late), JournalDisposition::Refused);
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let retry = scene
        .seal_explicit(
            &audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("stopped adapter never seals");
    assert_eq!(retry.gap, JournalGap::Stopped);
    let readmitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&readmitted),
        Err(AttestationRefusal::Stopped)
    );
    assert!(scene.model.project().objects.is_empty());

    // An unrelated proved scope stays useful on the same adapter.
    let mut scene = Scene::new(image_default());
    let proof_a = scene.attest();
    let other_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let mut other = AttestationFixture::new(other_image);
    let proof_b = scene
        .adapter
        .attest_key(&other.admit())
        .expect("second key attests");
    let doomed = begin_bytes(1, 1, create, 0);
    scene.ingest(&doomed);
    scene.ingest(&abandon_bytes(
        1,
        1,
        JOURNAL_REASON_ENTRY_COLLISION,
        (COOKIE, EXEC),
    ));
    let bootstrap_a = scene.bootstrap(proof_a, 0);
    assert_eq!(
        scene.seal(&bootstrap_a).expect_err("A refuses").gap,
        JournalGap::DomainTainted
    );
    let healthy = begin_bytes_image(2, 1, create, 0, (COOKIE + 1, EXEC));
    scene.admit_other_end(
        &mut other,
        "C_CreateObject",
        &end_bytes(&healthy, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50),
    );
    assert_eq!(scene.ingest(&healthy), JournalDisposition::BeginAdmitted);
    scene.ingest(&end_bytes(&healthy, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap_b = scene.bootstrap(proof_b, 1);
    let success = scene.seal(&bootstrap_b).expect("B seals");
    assert!(has_effect(&success.effects, "created"));

    // Unknown scope (fault change) voids every staged scope at once
    // and fences the loss explicitly; resumption names the fence and
    // proves new history above it, never below it and never vacuous.
    let audit = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    let frontier = scene.adapter.consumed_frontier();
    let failure = scene
        .seal_explicit(
            &audit,
            &bootstrap_b,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap_b),
        )
        .expect_err("fault change refuses");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    // The void is explicit: proved views retire and the loss counter
    // records the fenced interval.
    assert!(has_effect(&failure.effects, "retired"));
    assert!(scene.model.project().gap(super::ObjectGap::OutcomeLost) >= 1);
    let reproof = scene
        .adapter
        .attest_key(&other.admit())
        .expect("B re-attests");
    let fence = scene.adapter.consumed_through;
    assert_eq!(fence, 4);
    // Below the fence refuses; at the fence with no new history waits.
    for (cut, gap) in [
        (fence - 1, JournalGap::BootstrapMismatch),
        (fence, JournalGap::BoundNotReady),
    ] {
        let rebootstrap = BootstrapReceipt::scripted(
            reproof,
            BirthKind::AbsenceAppearance,
            cut,
            scene.closure_generation(),
        );
        // The void advanced the cumulative baseline to 8: the
        // resumption seals under the fresh epoch.
        let outcome = scene.seal_at(&rebootstrap, 8);
        assert_eq!(outcome.expect_err("fence gates resumption").gap, gap);
    }
    // New history above the fence seals under the fresh birth.
    let create = function_id("C_CreateObject");
    let healthy = begin_bytes_image(3, 1, create, 0, (COOKIE + 1, EXEC));
    scene.admit_other_end(
        &mut other,
        "C_CreateObject",
        &end_bytes(&healthy, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70),
    );
    scene.ingest(&healthy);
    scene.ingest(&end_bytes(&healthy, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    let rebootstrap = BootstrapReceipt::scripted(
        reproof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let success = scene
        .seal_at(&rebootstrap, 8)
        .expect("fresh attestation resumes above the fence");
    assert_eq!(success.prefix.birth_cut(), fence);
    assert_eq!(success.prefix.bootstrap_cut(), Some(fence + 1));
    assert!(has_effect(&success.effects, "created"));
}

#[test]
fn object_journal_abandon_bounded_lost_outcome() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Observed synchronous return at 5, ABANDON-9 at 7: the bound is
    // the return cut, never the disposal ordinal. An earlier seal
    // covers through 2; the derived fence lands strictly above the
    // pending bound at 6, which the model accepts.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(3);
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 40));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal covers through 2");
    let begin = begin_bytes(1, 2, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let mut pad = ordinary_for(&begin, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&begin, 0)),
        JournalDisposition::ReturnObserved
    );
    scene.ingest_ordinary(pad);
    assert_eq!(
        scene.ingest(&abandon_bytes(
            1,
            2,
            JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
            (COOKIE, EXEC)
        )),
        JournalDisposition::AbandonStaged
    );
    assert_eq!(scene.adapter.consumed_through, 7);
    // The birth stays below staged history; the seal derives the
    // model's fence strictly above the pending return cut. The bound
    // is the return cut 5, never the disposal ordinal 7: a mutant
    // deriving from disposal would fence 8, and a mutant skipping
    // the pending bound would fence 3 and leave the model refusing
    // its floor.
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("bounded loss seals");
    assert_eq!(success.prefix.birth_cut(), 0);
    assert_eq!(success.prefix.bootstrap_cut(), Some(6));
    assert!(
        !success.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: super::ObjectGap::BootstrapRefused
            }
        )),
        "derived fence clears the model floor"
    );
    assert!(success.prefix.settled()[0].abandoned);
    // The lost call creates no object result and no reference.
    assert!(!has_effect(&success.effects, "created"));
    assert!(!has_effect(&success.effects, "referenced"));
    assert!(!has_effect(&success.effects, "first-observed"));
    // A later seal keeps valid history flowing under the same pinned
    // birth: the next healthy creation settles, fenced above both
    // the recorded bound and the last sealed frontier.
    let healthy = begin_bytes(1, 3, create, 0);
    scene.ingest(&healthy);
    scene.ingest(&end_bytes(
        &healthy,
        OBJECT_ACTION_CREATE,
        0,
        ENTRY_NS + 120,
    ));
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("later seal passes");
    assert_eq!(success.prefix.birth_cut(), 0);
    assert_eq!(success.prefix.bootstrap_cut(), Some(8));
    assert!(has_effect(&success.effects, "created"));

    // Without corroboration the bound is not ready: the seal waits
    // with staged inputs kept, and a pending return never corroborates.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&begin, rv_pending())),
        JournalDisposition::OrdinaryCounted
    );
    scene.ingest(&abandon_bytes(
        1,
        1,
        JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
        (COOKIE, EXEC),
    ));
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("uncorroborated bound waits");
    assert_eq!(failure.gap, JournalGap::BoundNotReady);
    // The corroborating return in the other arrival order completes it.
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&begin, 0)),
        JournalDisposition::ReturnObserved
    );
    let mut pad = ordinary_for(&begin, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    scene.ingest_ordinary(pad);
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("late corroboration seals");
    assert_eq!(success.prefix.birth_cut(), 0);
    assert_eq!(success.prefix.bootstrap_cut(), Some(5));
}

#[test]
fn object_journal_continuity_precedes_result_reads() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Every repeated entry fact must agree exactly, or the END is a
    // contradiction: no completion is staged and no result is read.
    type Mutate = Box<dyn Fn(&mut [u8; 632])>;
    let mutations: Vec<(&str, Mutate)> = vec![
        ("image-cookie", Box::new(|end| end[24 + 288] ^= 0xFF)),
        ("image-exec", Box::new(|end| end[24 + 296] ^= 0xFF)),
        ("pid", Box::new(|end| end[24 + 16] ^= 0xFF)),
        ("session", Box::new(|end| end[24 + 32] ^= 0xFF)),
        ("slot", Box::new(|end| end[24 + 104] ^= 0xFF)),
        ("mechanism", Box::new(|end| end[24 + 48] ^= 0xFF)),
        ("capture", Box::new(|end| end[24 + 280] ^= 0x01)),
        ("slot-id", Box::new(|end| end[24 + 40] ^= 0xFF)),
        ("flags", Box::new(|end| end[24 + 56] ^= 0xFF)),
        ("user-type", Box::new(|end| end[24 + 112] ^= 0xFF)),
        ("entry-ip", Box::new(|end| end[24 + 328] ^= 0xFF)),
        ("entry-stamp", Box::new(|end| end[24 + 336] ^= 0xFF)),
        (
            "requested",
            Box::new(|end| {
                end[24 + 368 + 128] = 1;
                end[24 + 368 + 160] = 1;
                end[24 + 368 + 161] = 1;
            }),
        ),
        (
            "return-before-entry",
            Box::new(|end| {
                end[24..32].copy_from_slice(&(ENTRY_NS - 1).to_le_bytes());
                end[32..40].copy_from_slice(&0u64.to_le_bytes());
            }),
        ),
    ];
    for (name, mutate) in mutations {
        let mut scene = Scene::new(image_default());
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        let mut end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
        mutate(&mut end);
        assert_eq!(
            scene.ingest(&end),
            JournalDisposition::Contradiction(JournalContradiction::EndBeginMismatch),
            "{name} mismatch contradicts"
        );
    }

    // Input words and statuses disagree on a Destroy: both sides
    // decode (finite VALUE/UNREADABLE positions) but never complete.
    {
        use p11scope_ebpf_common::object_wire::OBJECT_ACTION_DESTROY;
        let mut scene = Scene::new(image_default());
        let destroy = function_id("C_DestroyObject");
        let mut begin = begin_bytes(1, 1, destroy, 0);
        put_u64(&mut begin, 88, 0x1111_1111_1111_1111);
        begin[126] = 1;
        scene.ingest(&begin);
        let mut end = end_bytes(&begin, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 50);
        end[24 + 368 + 16] ^= 0xFF;
        assert_eq!(
            scene.ingest(&end),
            JournalDisposition::Contradiction(JournalContradiction::EndBeginMismatch),
            "input word mismatch contradicts"
        );
    }
    {
        use p11scope_ebpf_common::object_wire::OBJECT_ACTION_DESTROY;
        let mut scene = Scene::new(image_default());
        let destroy = function_id("C_DestroyObject");
        let mut begin = begin_bytes(1, 1, destroy, 0);
        put_u64(&mut begin, 88, 0x1111_1111_1111_1111);
        begin[126] = 1;
        scene.ingest(&begin);
        let mut end = end_bytes(&begin, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 50);
        end[24 + 368 + 112] = 3;
        end[24 + 368 + 16..24 + 368 + 24].fill(0);
        assert_eq!(
            scene.ingest(&end),
            JournalDisposition::Contradiction(JournalContradiction::EndBeginMismatch),
            "input status mismatch contradicts"
        );
    }

    // A valid END for another descriptor decodes but never completes
    // this BEGIN: descriptor agreement is exact.
    {
        let mut scene = Scene::new(image_default());
        let sign = function_id("C_Sign");
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, sign, 0);
        scene.ingest(&begin);
        let foreign = begin_bytes(1, 1, create, 0);
        let end = end_bytes(&foreign, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
        // Same constants, so only the descriptor disagrees.
        assert_eq!(
            scene.ingest(&end),
            JournalDisposition::Contradiction(JournalContradiction::EndBeginMismatch)
        );
    }

    // The exact positive twin stages and settles.
    {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
        let bootstrap = scene.bootstrap(proof, 0);
        let success = scene.seal(&bootstrap).expect("exact agreement seals");
        assert!(has_effect(&success.effects, "created"));
    }
}

#[test]
fn object_journal_busy_before_end() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // A live-path BUSY stall ends the quantum with the cursor held:
    // the frontier covers exactly the consumed prefix, and the rest
    // flows on the next collection.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    scene.bind_session_drain();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    scene.prepare_record_claims(&[begin.to_vec(), end.to_vec()]);
    let mut script = BusyScript::new(vec![begin.to_vec(), end.to_vec()]);
    script.busy_after = Some(1);
    let mut drain = crate::events::EventDrain::over_test_domain(script, 7);
    let fault = ScriptedFaultCell::steady(7);
    let first = scene.adapter.collect_from_drain(
        &mut drain,
        &scene.descriptors,
        None,
        &fault,
        scene.fixture.h0_allocated_below(),
    );
    assert_eq!((first.ingested, first.ordinary), (1, 0));
    assert_eq!(scene.adapter.consumed_through, 1);
    let bootstrap = scene.bootstrap(proof, 0);
    let held = scene
        .seal_collected(&bootstrap, &first)
        .expect("prefix frontier seals");
    assert_eq!(held.prefix.open_keys().len(), 1);
    let second = scene.adapter.collect_from_drain(
        &mut drain,
        &scene.descriptors,
        None,
        &fault,
        scene.fixture.h0_allocated_below(),
    );
    assert_eq!((second.ingested, second.ordinary), (1, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene
        .seal_collected(&bootstrap, &second)
        .expect("completed frontier seals");
    assert!(has_effect(&success.effects, "created"));

    // A stall before the first record consumes nothing at all.
    // (Bound, so the zero-consumption proves the BUSY stall, not an
    // unbound-drain refusal.)
    let mut scene = Scene::new(image_default());
    scene.attest();
    scene.bind_session_drain();
    let mut script = BusyScript::new(vec![begin.to_vec()]);
    script.busy_after = Some(0);
    let mut drain = crate::events::EventDrain::over_test_domain(script, 7);
    let first = scene
        .adapter
        .collect_from_drain(&mut drain, &scene.descriptors, None, &fault, 0);
    assert_eq!((first.ingested, first.ordinary), (0, 0));
    assert_eq!(scene.adapter.consumed_through, 0);

    // The bounded path: Pending at the stop holds the frontier with
    // nothing consumed; Pending below the stop is the ungated-writer
    // error, also consuming nothing.
    let mut scene = Scene::new(image_default());
    let mut script = BusyScript::new(vec![begin.to_vec(), end.to_vec()]);
    script.pending_before = 1;
    let mut drain = crate::events::EventDrain::over_test_domain(script, 7);
    let outcome = scene
        .drain_bounded_to(&mut drain, 0)
        .expect("pending at the stop is legal");
    assert_eq!(outcome, (false, false));
    assert_eq!(scene.adapter.consumed_through, 0);
    let outcome = scene
        .drain_bounded_to(&mut drain, 16)
        .expect("bounded drain consumes to the stop");
    assert_eq!(outcome, (false, false));
    assert_eq!(scene.adapter.consumed_through, 2);

    let mut scene = Scene::new(image_default());
    let mut script = BusyScript::new(vec![begin.to_vec()]);
    script.pending_before = 1;
    let mut drain = crate::events::EventDrain::over_test_domain(script, 7);
    let outcome = scene.drain_bounded_to(&mut drain, 8);
    assert!(outcome.is_err(), "busy below the stop errors");
    assert_eq!(scene.adapter.consumed_through, 0);
}

#[test]
fn object_journal_frontier_requires_complete_disposition() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // A delayed seal proves exactly what prompt sealing proves.
    let build = |delayed: bool| {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest_calls(2);
        let create = function_id("C_CreateObject");
        let first = begin_bytes(1, 1, create, 0);
        scene.ingest(&first);
        scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 40));
        let held = scene.adapter.consumed_frontier();
        let second = begin_bytes(1, 2, create, 0);
        scene.ingest(&second);
        scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
        let bootstrap = scene.bootstrap(proof, 0);
        if !delayed {
            let frontier = held;
            let audit = scene.audit();
            scene
                .seal_explicit(
                    &audit,
                    &bootstrap,
                    frontier,
                    SessionBirthEvidence::scripted_for_receipt(&bootstrap),
                )
                .expect("prompt first seal passes");
        }
        let frontier = scene.adapter.consumed_frontier();
        let audit = scene.audit();
        scene
            .seal_explicit(
                &audit,
                &bootstrap,
                frontier,
                SessionBirthEvidence::scripted_for_receipt(&bootstrap),
            )
            .expect("final seal passes");
        // Proved relationships only: the prompt run's second seal
        // reuses the covered bootstrap and counts one expected
        // BootstrapRefused gap the delayed run never takes.
        let projection = scene.model.project();
        format!(
            "{:?}{:?}{:?}",
            projection.objects, projection.sessions, projection.usage
        )
    };
    assert_eq!(build(false), build(true));

    // A frontier below the sealed-through cut regresses.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 40));
    let held = scene.adapter.consumed_frontier();
    let second = begin_bytes(1, 2, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal passes");
    let audit = scene.audit();
    let failure = scene
        .seal_explicit(
            &audit,
            &bootstrap,
            held,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("regressed frontier refuses");
    assert_eq!(failure.gap, JournalGap::FrontierRegression);

    // Undisposed H3 history refuses without voiding: the same staged
    // inputs seal once disposition covers them.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let short = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_clean(frontier.cut() - 1),
        scene.closure_generation(),
        frontier.cut() + 1,
    );
    let failure = scene
        .seal_explicit(
            &short,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("undisposed H3 refuses");
    assert_eq!(failure.gap, JournalGap::H3Pending);
    let audit = scene.audit();
    let success = scene
        .seal_explicit(
            &audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect("covered disposition seals the kept inputs");
    assert_eq!(success.prefix.settled().len(), 1);

    // A staged H3 loss voids and fences: resumption names the
    // fence and proves new history above it.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        3,
    );
    let failure = scene
        .seal_explicit(
            &loss,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("H3 loss refuses");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    // Vacuous resumption at the fence waits for new history.
    let fence = scene.adapter.consumed_through;
    assert_eq!(fence, 2);
    let resume = BootstrapReceipt::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let audit = scene.audit();
    let waiting = scene
        .seal_explicit(
            &audit,
            &resume,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&resume),
        )
        .expect_err("empty resumption waits");
    assert_eq!(waiting.gap, JournalGap::BoundNotReady);
    // New history above the fence seals under the fresh birth. The
    // void cleared admission claims: re-attest for the new history.
    scene.attest();
    let again = begin_bytes(1, 2, create, 0);
    scene.ingest(&again);
    scene.ingest(&end_bytes(&again, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let success = scene
        .seal(&resume)
        .expect("resumption seals above the fence");
    assert_eq!(success.prefix.birth_cut(), fence);
    assert_eq!(success.prefix.bootstrap_cut(), Some(fence + 1));
    assert_eq!(success.prefix.settled().len(), 1);
    assert!(has_effect(&success.effects, "created"));
}

#[test]
fn object_journal_retained_cursor_discard_audit() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // One malformed record in a real collection refuses the seal and
    // voids the tick's staged inputs.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    let fault = ScriptedFaultCell::steady(7);
    let collection =
        scene.collect_records(vec![begin.to_vec(), vec![0u8; 100], end.to_vec()], &fault);
    assert_eq!(collection.malformed_delta, 1);
    assert_eq!((collection.ingested, collection.ordinary), (2, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal_collected(&bootstrap, &collection)
        .expect_err("malformed tick refuses");
    assert_eq!(failure.gap, JournalGap::Malformed);
    // Resumption names the void fence: vacuous at the fence waits,
    // and new history above it seals under the fresh birth.
    let fence = scene.adapter.consumed_through;
    assert_eq!(fence, 2);
    let resume = BootstrapReceipt::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let clean = JournalCollection {
        malformed_delta: 0,
        ..collection
    };
    let waiting = scene
        .seal_collected(&resume, &clean)
        .expect_err("empty resumption waits");
    assert_eq!(waiting.gap, JournalGap::BoundNotReady);
    // The void cleared admission claims: re-attest for the new history.
    scene.attest();
    let again = begin_bytes(1, 2, create, 0);
    let collection = scene.collect_records(
        vec![
            again.to_vec(),
            end_bytes(&again, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60).to_vec(),
        ],
        &fault,
    );
    assert_eq!(collection.malformed_delta, 0);
    let success = scene
        .seal_collected(&resume, &collection)
        .expect("resumption seals above the fence");
    assert_eq!(success.prefix.birth_cut(), fence);
    assert_eq!(success.prefix.bootstrap_cut(), Some(fence + 1));
    assert_eq!(success.prefix.settled().len(), 1);

    // A fault change across the tick refuses and voids, through the
    // same collection evidence.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    let fault = ScriptedFaultCell::sequence(vec![7, 8]);
    let collection = scene.collect_records(vec![begin.to_vec()], &fault);
    assert_eq!((collection.fault_before, collection.fault_after), (7, 8));
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal_collected(&bootstrap, &collection)
        .expect_err("changed fault refuses");
    assert_eq!(failure.gap, JournalGap::FaultChanged);

    // An unreadable fault stages nothing and refuses; a saturated
    // fault stops the adapter permanently.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    let fault = ScriptedFaultCell::failing();
    let collection = scene.collect_records(vec![begin.to_vec()], &fault);
    assert_eq!((collection.ingested, collection.ordinary), (0, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal_collected(&bootstrap, &collection)
        .expect_err("unreadable fault refuses");
    assert_eq!(failure.gap, JournalGap::FaultUnreadable);
    let fault = ScriptedFaultCell::sequence(vec![u64::MAX]);
    let collection = scene.collect_records(vec![begin.to_vec()], &fault);
    let failure = scene
        .seal_collected(&bootstrap, &collection)
        .expect_err("saturated fault refuses");
    assert_eq!(failure.gap, JournalGap::FaultSaturated);
    let readmitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&readmitted),
        Err(AttestationRefusal::Stopped)
    );

    // A clean mixed collection counts every form and seals.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    let mut pad = ordinary_for(&begin, 0);
    pad.slot = 99;
    let fault = ScriptedFaultCell::steady(7);
    let collection = scene.collect_records(
        vec![
            begin.to_vec(),
            crate::events::event_bytes(&pad),
            end.to_vec(),
        ],
        &fault,
    );
    assert_eq!((collection.ingested, collection.ordinary), (2, 1));
    assert_eq!(collection.malformed_delta, 0);
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene
        .seal_collected(&bootstrap, &collection)
        .expect("clean mixed tick seals");
    assert!(has_effect(&success.effects, "created"));
}

#[test]
fn object_journal_pending_and_floor_capacity() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // The 4,097th open call at the 4,096 policy bound records its
    // refusal; a corroborated synchronous return bounds it and the
    // seal clears the refusal without a bootstrap refusal.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(4_097);
    let create = function_id("C_CreateObject");
    for sequence in 1..=4_096u64 {
        let begin = begin_bytes(1, sequence, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    }
    let refused = begin_bytes(1, 4_097, create, 0);
    assert_eq!(
        scene.ingest(&refused),
        JournalDisposition::BeginRefusedCapacity
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene.seal(&bootstrap).expect_err("unbounded refusal waits");
    assert_eq!(failure.gap, JournalGap::BoundNotReady);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&refused, 0)),
        JournalDisposition::ReturnObserved
    );
    let mut pad = ordinary_for(&refused, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("bounded refusal seals");
    // The held opens pin below the floors, so the seal continues
    // without claiming new authority; the 4,098 bound lives in the
    // model's floor, and the staged refusal is disposed.
    assert_eq!(success.prefix.birth_cut(), 0);
    assert_eq!(success.prefix.bootstrap_cut(), None);
    assert_eq!(success.prefix.open_keys().len(), 4_096);
    assert!(scene.adapter.refused.is_empty());

    // Small injected bounds refuse overflow exactly: two opens, two
    // refusals, then the third refusal overflows and taints.
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 2,
            thread_floors: 8,
            refused_begins: 2,
            domain_keys: 4,
            image_sightings: 8,
        },
    );
    for sequence in 1..=2u64 {
        let begin = begin_bytes(1, sequence, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    }
    for sequence in 3..=4u64 {
        let begin = begin_bytes(1, sequence, create, 0);
        assert_eq!(
            scene.ingest(&begin),
            JournalDisposition::BeginRefusedCapacity
        );
    }
    let begin = begin_bytes(1, 5, create, 0);
    assert_eq!(
        scene.ingest(&begin),
        JournalDisposition::Contradiction(JournalContradiction::RefusedOverflow)
    );
    let admitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted)
    );

    // The 16,449th thread at the 16,448 policy floor bound refuses
    // with the image tainted; seals are refused before any model
    // input for the overflow. Batches seal and prune so only floors
    // accumulate.
    let mut scene = Scene::new(image_default());
    // H3 admits each call before its batch seals; conversions
    // consume as they go (one in-flight admission stays ahead).
    let proof = scene.attest();
    let bootstrap = scene.bootstrap(proof, 0);
    for batch in 0..64u64 {
        for thread in 1..=256u64 {
            scene.attest();
            let ticket = batch * 256 + thread;
            let begin = begin_bytes(ticket, 1, create, 0);
            assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
            scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
        }
        scene.seal(&bootstrap).expect("batch seal prunes");
    }
    for thread in 16_384 + 1..=16_448u64 {
        scene.attest();
        let begin = begin_bytes(thread, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    }
    scene.seal(&bootstrap).expect("final batch seals");
    let begin = begin_bytes(16_449, 1, create, 0);
    assert_eq!(
        scene.ingest(&begin),
        JournalDisposition::Contradiction(JournalContradiction::FloorExhausted)
    );
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let failure = scene
        .seal_explicit(
            &audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("tainted image never seals");
    assert_eq!(failure.gap, JournalGap::ImageTainted);

    // The domain-key table refuses past its injected bound.
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 8,
            thread_floors: 8,
            refused_begins: 8,
            domain_keys: 1,
            image_sightings: 8,
        },
    );
    scene.attest();
    let mut other = AttestationFixture::new(ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    });
    assert_eq!(
        scene.adapter.attest_key(&other.admit()),
        Err(AttestationRefusal::KeysExhausted)
    );
}

#[test]
fn object_journal_neutral_s1_calls_close_prefix() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // A neutral call holds the settlement watermark exactly like an
    // object call: the completed creation below it applies only once
    // the neutral call closes, and the neutral call itself contributes
    // no object effect.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    scene.attest_function("C_Sign");
    let create = function_id("C_CreateObject");
    let sign = function_id("C_Sign");
    let neutral = begin_bytes(1, 1, sign, 0);
    scene.ingest(&neutral);
    let begin = begin_bytes(1, 2, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let held = scene.seal(&bootstrap).expect("neutral-open prefix seals");
    assert_eq!(held.prefix.settled().len(), 2);
    assert_eq!(held.prefix.open_keys().len(), 1);
    assert!(!has_effect(&held.effects, "created"));
    assert!(scene.model.project().objects.is_empty());
    scene.ingest(&end_bytes_absent(&neutral, 0, ENTRY_NS + 60));
    let success = scene.seal(&bootstrap).expect("closed prefix seals");
    assert!(has_effect(&success.effects, "created"));
    // Each terminal converts once: the held creation completes
    // without a duplicate-completion gap on the second seal.
    assert!(
        !success.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: super::ObjectGap::DuplicateCompletion
            }
        )),
        "no duplicate completion"
    );
    assert!(success.prefix.open_keys().is_empty());
    assert_eq!(scene.model.project().objects.len(), 1);
}

#[test]
fn object_journal_sequence_scope_frontier() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // A delayed first route retains its original BEGIN cut.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    let mut pad = ordinary_for(&begin, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    scene.ingest_ordinary(pad);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    assert_eq!(scene.adapter.consumed_through, 4);
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("delayed seal passes");
    assert_eq!(success.prefix.settled()[0].begin_cut, 1);

    // One pending lease: re-sealing the same frontier waits for new
    // history instead of settling nothing, and a converted call never
    // re-mints on a later seal.
    let second = scene.seal(&bootstrap).expect_err("repeat seal waits");
    assert_eq!(second.gap, JournalGap::BoundNotReady);
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    let third = scene.seal(&bootstrap).expect("later seal passes");
    assert_eq!(third.prefix.settled().len(), 1);
    assert_eq!(third.prefix.settled()[0].begin_cut, 5);

    // Settlement releases the lease: after a pruning seal the same
    // small table admits new calls instead of refusing capacity.
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 2,
            thread_floors: 8,
            refused_begins: 8,
            domain_keys: 4,
            image_sightings: 8,
        },
    );
    let proof = scene.attest_calls(2);
    for sequence in 1..=2u64 {
        let begin = begin_bytes(1, sequence, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    }
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("pruning seal passes");
    for sequence in 3..=4u64 {
        let begin = begin_bytes(1, sequence, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    }
}

/// Frozen closure census: every catalog ordinal pins its class.
/// Any H2 acceptance change, catalog renumbering, or classification
/// edit breaks this test and requires an explicit amendment — never
/// a silent default.
#[test]
fn object_journal_closure_census_is_frozen() {
    // Explicit lists are well-formed: distinct, inventoried, not
    // modeled, disjoint, and classified as labeled.
    for list in [
        NEGATIVE_ONLY_FUNCTIONS.as_slice(),
        PROVED_IRRELEVANT_FUNCTIONS.as_slice(),
    ] {
        let mut sorted = list.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), list.len(), "duplicate in {list:?}");
        for name in list {
            assert!(
                crate::kinds::descriptor(name).is_some(),
                "{name} not in inventory"
            );
        }
    }
    for name in NEGATIVE_ONLY_FUNCTIONS {
        assert!(
            !PROVED_IRRELEVANT_FUNCTIONS.contains(&name),
            "{name} in both lists"
        );
    }
    // (ordinal, name, class) for every non-modeled function.
    // P4: ordinal 0 (C_Initialize) left this
    // table for the modeled set as lifecycle::CRYPTOKI_INITIALIZE.
    // KEM (92/93) left this table when packet 6.07c modeled it.
    let pinned: [(u32, &str, EndpointClass); 25] = [
        (2, "C_GetInfo", EndpointClass::ProvedIrrelevant),
        (3, "C_GetFunctionList", EndpointClass::ProvedIrrelevant),
        (4, "C_GetSlotList", EndpointClass::ProvedIrrelevant),
        (5, "C_GetSlotInfo", EndpointClass::ProvedIrrelevant),
        (6, "C_GetTokenInfo", EndpointClass::ProvedIrrelevant),
        (7, "C_GetMechanismList", EndpointClass::ProvedIrrelevant),
        (8, "C_GetMechanismInfo", EndpointClass::ProvedIrrelevant),
        (9, "C_InitToken", EndpointClass::NegativeOnlyAffecting),
        (10, "C_InitPIN", EndpointClass::ProvedIrrelevant),
        (11, "C_SetPIN", EndpointClass::ProvedIrrelevant),
        (15, "C_GetSessionInfo", EndpointClass::ProvedIrrelevant),
        (16, "C_GetOperationState", EndpointClass::ProvedIrrelevant),
        (63, "C_SeedRandom", EndpointClass::ProvedIrrelevant),
        (64, "C_GenerateRandom", EndpointClass::ProvedIrrelevant),
        (65, "C_GetFunctionStatus", EndpointClass::ProvedIrrelevant),
        (66, "C_CancelFunction", EndpointClass::ProvedIrrelevant),
        (67, "C_WaitForSlotEvent", EndpointClass::ProvedIrrelevant),
        (68, "C_GetInterfaceList", EndpointClass::ProvedIrrelevant),
        (69, "C_GetInterface", EndpointClass::ProvedIrrelevant),
        (
            98,
            "C_GetSessionValidationFlags",
            EndpointClass::ProvedIrrelevant,
        ),
        (99, "C_AsyncComplete", EndpointClass::NegativeOnlyAffecting),
        (100, "C_AsyncGetID", EndpointClass::NegativeOnlyAffecting),
        (101, "C_AsyncJoin", EndpointClass::NegativeOnlyAffecting),
        (
            102,
            "C_WrapKeyAuthenticated",
            EndpointClass::NegativeOnlyAffecting,
        ),
        (
            103,
            "C_UnwrapKeyAuthenticated",
            EndpointClass::NegativeOnlyAffecting,
        ),
    ];
    for (ordinal, name, class) in pinned {
        assert_eq!(
            pkcs11_module::function_name(ordinal as usize),
            Some(name),
            "catalog renumbered at {ordinal}"
        );
        assert!(
            !crate::semantics_objects::state::is_modeled_function(ordinal),
            "{name} became modeled"
        );
        assert_eq!(endpoint_class(ordinal), Some(class), "{name}");
    }
    // Everything else named is modeled; the census totals pin the
    // split so no function hides in the default arm.
    let mut modeled = 0u32;
    for ordinal in 0..104u32 {
        if pinned.iter().any(|entry| entry.0 == ordinal) {
            continue;
        }
        assert_eq!(
            endpoint_class(ordinal),
            Some(EndpointClass::ModeledAffecting),
            "ordinal {ordinal} left the modeled set"
        );
        modeled += 1;
    }
    assert_eq!(modeled, 79, "modeled census moved");
    // Catalog gap sentinel: ordinal 104 is unnamed today. Filling it
    // must amend this census; until then it is refused, and so is
    // everything beyond the descriptor table.
    assert_eq!(pkcs11_module::function_name(104), None);
    assert_eq!(endpoint_class(104), None);
    assert_eq!(endpoint_class(105), None);
    assert_eq!(endpoint_class(106), None);
    assert_eq!(endpoint_class(u32::MAX), None);
}

#[test]
fn object_journal_negative_only_invocation_invalidates() {
    use p11scope_ebpf_common::object_journal::JOURNAL_BEGIN_NO_END;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // A linked negative-only endpoint permits the pre-invocation
    // positive twin: healthy history seals before it is ever invoked.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("pre-invocation twin seals");
    // Its actual invocation arrives as the frozen valid NO_END signal
    // and invalidates the possibly affected incarnation before any
    // user effect can be proven: staged entries are disposed,
    // attestation refuses, and no later seal proves.
    // P4: C_Initialize is modeled now; C_InitToken (explicitly
    // still negative-only) carries the invocation exemplar.
    let init = function_id("C_InitToken");
    let invoked = begin_bytes(1, 2, init, JOURNAL_BEGIN_NO_END);
    assert_eq!(
        scene.ingest(&invoked),
        JournalDisposition::NegativeOnlyInvalidated
    );
    assert!(scene.adapter.open.is_empty());
    let readmitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&readmitted),
        Err(AttestationRefusal::ImageTainted)
    );
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("invoked incarnation never seals");
    assert_eq!(refused.gap, JournalGap::ImageTainted);
    // Sealed history stays: the pre-invocation creation is retained.
    assert_eq!(scene.model.project().objects.len(), 1);

    // A negative-only invocation promising an END violates the frozen
    // NO_END entry rule: contradiction, not a signal. KEM used to be
    // the control here; it is modeled now, so the still-negative
    // authenticated wrap carries the control.
    let mut scene = Scene::new(image_default());
    scene.attest();
    let auth_wrap = function_id("C_WrapKeyAuthenticated");
    assert_eq!(
        scene.ingest(&begin_bytes(1, 1, auth_wrap, 0)),
        JournalDisposition::Contradiction(JournalContradiction::UnclosedEndpoint)
    );
    let readmitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&readmitted),
        Err(AttestationRefusal::ImageTainted)
    );
}

#[test]
fn object_journal_irrelevant_begin_contradicts_table() {
    // The producer never journals proved-irrelevant functions: a BEGIN
    // naming one contradicts the frozen table and taints the image
    // before any key state advances.
    let mut scene = Scene::new(image_default());
    scene.attest();
    let info = function_id("C_GetInfo");
    assert_eq!(
        scene.ingest(&begin_bytes(1, 1, info, 0)),
        JournalDisposition::Contradiction(JournalContradiction::UnclosedEndpoint)
    );
    assert!(scene.adapter.open.is_empty());
    assert!(!scene.adapter.floors.contains_key(&1));
    let readmitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&readmitted),
        Err(AttestationRefusal::ImageTainted)
    );
}

#[test]
fn object_journal_neutral_operation_history() {
    use p11scope_ebpf_common::object_wire::{
        OBJECT_ACTION_ACCESS, OBJECT_ACTION_CREATE, OBJECT_ACTION_DESTROY, OBJECT_ACTION_GET,
    };

    // Nonempty create/Get/Sign/Verify and message histories ingest
    // through the frozen endpoint table and seal healthy: settled
    // calls keep S1 payload order with no invented references, and
    // only the creation establishes an object.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    for name in [
        "C_GetAttributeValue",
        "C_SignInit",
        "C_Sign",
        "C_VerifyInit",
        "C_Verify",
        "C_SignMessage",
        "C_DestroyObject",
    ] {
        scene.attest_function(name);
    }
    let create = function_id("C_CreateObject");
    let getattr = function_id("C_GetAttributeValue");
    let sign_init = function_id("C_SignInit");
    let sign = function_id("C_Sign");
    let verify_init = function_id("C_VerifyInit");
    let verify = function_id("C_Verify");
    let sign_message = function_id("C_SignMessage");
    let destroy = function_id("C_DestroyObject");
    // (function, tail action): row calls carry their action, rowless
    // neutrals ride the absent-tail path.
    let history = [
        (create, Some(OBJECT_ACTION_CREATE)),
        (getattr, Some(OBJECT_ACTION_GET)),
        (sign_init, Some(OBJECT_ACTION_ACCESS)),
        (sign, None),
        (verify_init, Some(OBJECT_ACTION_ACCESS)),
        (verify, None),
        (sign_message, None),
        (destroy, Some(OBJECT_ACTION_DESTROY)),
    ];
    let mut sequence = 0u64;
    let mut begin_cuts = Vec::new();
    for (function, action) in history {
        sequence += 1;
        let mut begin = begin_bytes(1, sequence, function, 0);
        // Row calls with input positions carry a non-absent input
        // status. Every input names the created handle, so the whole
        // history grounds on one proven key.
        if function == getattr
            || function == sign_init
            || function == verify_init
            || function == destroy
        {
            put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
            begin[126] = 1;
        }
        scene.ingest(&begin);
        begin_cuts.push(scene.adapter.consumed_through);
        let end = match action {
            Some(action) => end_bytes(&begin, action, 0, ENTRY_NS + 50),
            None => end_bytes_absent(&begin, 0, ENTRY_NS + 50),
        };
        assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    }
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("neutral history seals");
    let settled = success.prefix.settled();
    assert_eq!(settled.len(), history.len());
    assert!(success.prefix.open_keys().is_empty());
    for (summary, ((function, _), cut)) in settled.iter().zip(history.iter().zip(begin_cuts.iter()))
    {
        assert_eq!(summary.function, *function);
        assert_eq!(summary.begin_cut, *cut);
        assert!(!summary.abandoned);
    }
    let mut tickets: Vec<_> = settled.iter().map(|summary| summary.ticket).collect();
    tickets.sort();
    tickets.dedup();
    assert_eq!(tickets.len(), history.len(), "one ticket per call");
    let objects = &scene.model.project().objects;
    assert_eq!(objects.len(), 1);
    assert_eq!(
        objects[0].lifetime,
        crate::semantics_objects::Lifetime::Destroyed
    );
}

#[test]
fn object_journal_exec_marker_birth_requires_novel_image() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // A birth BEGIN as the image's first observed record attests as
    // an exec-marker birth through the production constructor and
    // seals.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    let birth = BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(proof, BirthKind::ExecMarker, 0, scene.closure_generation()),
    )
    .expect("novel image births");
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    scene.seal(&birth).expect("exec birth seals");

    // An image observed before its first affecting call is novel at
    // cut zero but not at cut one; the same cut one births as absence
    // and seals the later affecting call.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    let mut seen = ordinary_for(&begin, 0);
    seen.slot = 99;
    scene.ingest_algorithm_quiet(seen);
    scene.ingest(&begin);
    BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(proof, BirthKind::ExecMarker, 0, scene.closure_generation()),
    )
    .expect("novel at cut zero");
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                proof,
                BirthKind::ExecMarker,
                1,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::NoveltyBroken)
    );
    let absence = BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(
            proof,
            BirthKind::AbsenceAppearance,
            1,
            scene.closure_generation(),
        ),
    )
    .expect("observed quiet life births as absence");
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let success = scene.seal(&absence).expect("absence birth seals");
    assert_eq!(success.prefix.settled().len(), 1);
    assert!(success.prefix.open_keys().is_empty());

    // An affecting ordinary before the cut breaks both kinds: the
    // image was already affecting provider state when observed.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let sign = function_id("C_Sign");
    let begin = begin_bytes(1, 1, create, 0);
    let mut affecting = ordinary_for(&begin, 0);
    affecting.slot = 99;
    affecting.target_function = sign;
    scene.ingest_ordinary(affecting);
    scene.ingest(&begin);
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                proof,
                BirthKind::ExecMarker,
                1,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::NoveltyBroken)
    );
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                proof,
                BirthKind::AbsenceAppearance,
                1,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::AbsenceUnproven)
    );

    // An unclassified ordinary function is suspect, never quiet.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    let mut unknown = ordinary_for(&begin, 0);
    unknown.slot = 99;
    unknown.target_function = 104;
    scene.ingest_ordinary(unknown);
    scene.ingest(&begin);
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                proof,
                BirthKind::AbsenceAppearance,
                1,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::AbsenceUnproven)
    );

    // A birth with zero observed history proves nothing: attestation
    // refuses, and the seal maps it to a bootstrap mismatch.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                proof,
                BirthKind::ExecMarker,
                0,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::ImageUnknown)
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("unknown image never seals");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
}

/// DEMO-4 late attach: an image already affecting provider
/// state before the cut (the already-running browser) can never
/// birth as exec or absence, but births as attach-observed at
/// the cut and seals calls that start after it. The birth
/// claims nothing about pre-cut history. A tainted or
/// never-sighted image still refuses, and an audit failure
/// after the cut breaks the attach chain.
#[test]
fn object_journal_attach_birth_for_preexisting_image() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let sign = function_id("C_Sign");
    let begin = begin_bytes(1, 1, create, 0);
    let mut affecting = ordinary_for(&begin, 0);
    affecting.slot = 99;
    affecting.target_function = sign;
    scene.ingest_ordinary(affecting);
    scene.ingest(&begin);
    // Exec and absence keep refusing this history (pinned above);
    // attach-observed attests at the same cut.
    let birth = BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(
            proof,
            BirthKind::AttachObserved,
            1,
            scene.closure_generation(),
        ),
    )
    .expect("pre-existing image births as attach-observed");
    assert_eq!(birth.birth(), BirthKind::AttachObserved);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let success = scene.seal(&birth).expect("attach birth seals");
    assert_eq!(success.prefix.settled().len(), 1);

    // Zero observed history still proves nothing.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                proof,
                BirthKind::AttachObserved,
                0,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::ImageUnknown)
    );
}

/// v0.7.0 issue 1 (verify level): an attach-observed birth over a
/// DIRTY marker word attests and seals. DIRTY proves a lost
/// prefix (a watched call was refused or lost before the cut),
/// which attach-observed accounts as not-attributed; it never
/// authorizes exec or absence. The seal re-checks the same fresh
/// word through the same rule, so the birth keeps sealing.
#[test]
fn object_journal_attach_birth_accepts_dirty_marker_word() {
    use p11scope_ebpf_common::journal_marker::MARKER_DIRTY;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let sign = function_id("C_Sign");
    let begin = begin_bytes(1, 1, create, 0);
    let mut affecting = ordinary_for(&begin, 0);
    affecting.slot = 99;
    affecting.target_function = sign;
    scene.ingest_ordinary(affecting);
    scene.ingest(&begin);
    let image = (proof.key.cookie, proof.key.exec);
    let evidence = SessionBirthEvidence::scripted_with_marker_word(
        image,
        BirthKind::AttachObserved,
        scene.closure_generation(),
        MARKER_DIRTY,
    );
    let birth = BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted_with_evidence(
            proof,
            BirthKind::AttachObserved,
            1,
            scene.closure_generation(),
            evidence,
        ),
    )
    .expect("attach-observed attests over a DIRTY marker");
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let audit = scene.audit();
    let frontier = scene.adapter.consumed_frontier();
    let fresh = SessionBirthEvidence::scripted_with_marker_word(
        image,
        BirthKind::AttachObserved,
        scene.closure_generation(),
        MARKER_DIRTY,
    );
    let success = scene
        .seal_explicit(&audit, &birth, frontier, fresh)
        .expect("the seal re-check accepts the DIRTY word");
    assert_eq!(success.prefix.settled().len(), 1);
}

#[test]
fn object_journal_absence_birth_requires_clean_chain() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // An audit failure between first sighting and birth breaks the
    // clean chain the witness requires, even though the failure kept
    // staged inputs.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    let mut seen = ordinary_for(&begin, 0);
    seen.slot = 99;
    scene.ingest_algorithm_quiet(seen);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let pending = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through - 1),
        scene.closure_generation(),
        scene.adapter.consumed_through + 1,
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let failure = scene
        .seal_explicit(
            &pending,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("undisposed H3 refuses");
    assert_eq!(failure.gap, JournalGap::H3Pending);
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                proof,
                BirthKind::AbsenceAppearance,
                1,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::AbsenceUnproven)
    );

    // A forked child observed only through an inherited terminal can
    // never birth: the orphan END taints the child image while the
    // parent stays useful.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let parent = begin_bytes(1, 1, create, 0);
    scene.ingest(&parent);
    let child_begin = begin_bytes_image(9, 1, create, 0, (COOKIE + 7, EXEC));
    let orphan = end_bytes(&child_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&orphan),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    let child_image = ImageIdentity {
        task_cookie: COOKIE + 7,
        exec_id: EXEC,
    };
    let mut child_fixture = AttestationFixture::new(child_image);
    assert_eq!(
        scene.adapter.attest_key(&child_fixture.admit()),
        Err(AttestationRefusal::ImageTainted)
    );
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("parent seals despite the fork");

    // A fork record sighting the child marks inheritance as
    // affecting: the child can neither exec-birth above the fork nor
    // claim absence, while the parent's own quiet sighting births.
    let mut scene = Scene::new(image_default());
    let parent_proof = scene.attest();
    let child_image = ImageIdentity {
        task_cookie: COOKIE + 9,
        exec_id: EXEC,
    };
    let mut child_fixture = AttestationFixture::new(child_image);
    let child_proof = scene
        .adapter
        .attest_key(&child_fixture.admit())
        .expect("child key attests");
    let begin = begin_bytes(1, 1, create, 0);
    let mut fork = ordinary_for(&begin, 0);
    fork.slot = 99;
    fork.child_image = child_image;
    scene.ingest_algorithm_quiet(fork);
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                child_proof,
                BirthKind::ExecMarker,
                1,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::NoveltyBroken)
    );
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                child_proof,
                BirthKind::AbsenceAppearance,
                1,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::AbsenceUnproven)
    );
    scene.ingest(&begin);
    BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(
            parent_proof,
            BirthKind::AbsenceAppearance,
            1,
            scene.closure_generation(),
        ),
    )
    .expect("parent quiet life births");
}

#[test]
fn object_journal_birth_cut_covers_and_pins_history() {
    // Direct: the cover rule over staged begins, ignoring staged
    // history for other images and vacuous when nothing is staged.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let image = (COOKIE, EXEC);
    let live = scene.adapter.live_keys_for_image(image);
    assert!(
        scene
            .adapter
            .birth_covers_staged(proof.key, &live, image, 0)
    );
    scene.ingest(&begin_bytes(1, 1, create, 0));
    scene.prepare_claims();
    assert!(
        scene
            .adapter
            .birth_covers_staged(proof.key, &live, image, 0)
    );
    assert!(
        !scene
            .adapter
            .birth_covers_staged(proof.key, &live, image, 1)
    );
    assert!(
        scene
            .adapter
            .birth_covers_staged(proof.key, &live, (COOKIE + 1, EXEC), 1)
    );

    // Pinning: the birth pins per key-era at first seal. Another
    // image's record lands first, so the scene image is first
    // sighted at 2 and both cuts 0 and 1 verify as exec-novel; the
    // moved birth still refuses on the pin alone.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let anchor = begin_bytes(1, 1, create, 0);
    let mut foreign = ordinary_for(&anchor, 0);
    foreign.slot = 99;
    foreign.image = ImageIdentity {
        task_cookie: COOKIE + 3,
        exec_id: EXEC,
    };
    foreign.target_function = function_id("C_GetInfo");
    scene.ingest_ordinary(foreign);
    scene.ingest(&begin_bytes(1, 1, create, 0));
    let first = scene.bootstrap(proof, 0);
    scene.seal(&first).expect("first seal pins the birth");
    let moved = scene.bootstrap(proof, 1);
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &audit,
            &moved,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&moved),
        )
        .expect_err("moved birth refuses");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
    // A repeat at the unchanged frontier waits instead of
    // succeeding vacuously; new history resumes progress under the
    // same pinned birth.
    let repeat = scene.seal(&first).expect_err("repeat waits");
    assert_eq!(repeat.gap, JournalGap::BoundNotReady);
    scene.ingest(&begin_bytes(1, 2, create, 0));
    scene.seal(&first).expect("pinned birth re-seals");
}

#[test]
fn object_journal_closure_generation_binds_seal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Healthy history seals under the observed sealing generation.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("observed-closure seal passes");
    // A later sealing advances the closure: both envelopes are
    // genuinely sealed, so the newer generation is strictly
    // greater. Advancing retires old audits and old receipts alike.
    let aux = AttestationFixture::new(image_default());
    let advanced = aux.attachment().generation();
    assert!(
        advanced > scene.closure_generation(),
        "later sealings mint strictly greater generations"
    );
    assert!(
        scene
            .adapter
            .install_closure_grant(&SessionClosureGrant::observe(aux.attachment()))
    );
    let frontier = scene.adapter.consumed_frontier();
    let stale_audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &stale_audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("stale audit refuses");
    assert_eq!(refused.gap, JournalGap::ClosureStale);
    let fresh_audit = JournalAuditReceipt::scripted(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        advanced,
    );
    let refused = scene
        .seal_explicit(
            &fresh_audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("stale receipt refuses");
    assert_eq!(refused.gap, JournalGap::ClosureStale);
    // Fresh production attestation under the live generation seals
    // new history.
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let birth = BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(proof, BirthKind::ExecMarker, 0, advanced),
    )
    .expect("live generation attests");
    let frontier = scene.adapter.consumed_frontier();
    let fresh_audit = JournalAuditReceipt::scripted(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        advanced,
    );
    let success = scene
        .seal_explicit(
            &fresh_audit,
            &birth,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&birth),
        )
        .expect("live generation seals");
    assert_eq!(success.prefix.settled().len(), 1);
    // Regressions refuse; repeats are idempotent; stale attestation
    // refuses at the constructor.
    assert!(
        !scene
            .adapter
            .install_closure_grant(&SessionClosureGrant::observe(scene.attachment()))
    );
    assert!(
        scene
            .adapter
            .install_closure_grant(&SessionClosureGrant::observe(aux.attachment()))
    );
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                proof,
                BirthKind::ExecMarker,
                0,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::ClosureStale)
    );
}

#[test]
fn object_journal_stop_provider_continues() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // One creation seals, one call stays held, then stop invalidates
    // the tracked incarnation and reports it.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let held = begin_bytes(1, 2, create, 0);
    scene.ingest(&held);
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("pre-stop seal passes");
    scene.adapter.stop(&mut scene.model);
    assert!(scene.model.project().gap(super::ObjectGap::Loss) >= 1);
    // The provider's late terminal meets a stopped adapter: refused
    // as unjournaled, never terminal proof and never a
    // contradiction. Stop Q is no terminal bound.
    let late = end_bytes(&held, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 90);
    let consumed = scene.adapter.consumed_through;
    assert_eq!(scene.ingest(&late), JournalDisposition::Refused);
    assert_eq!(scene.adapter.consumed_through, consumed + 1);
    assert_eq!(scene.ingest(&held), JournalDisposition::Refused);
    // Seals and attestations refuse; sealed history stays.
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("stopped adapter never seals");
    assert_eq!(refused.gap, JournalGap::Stopped);
    let readmitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&readmitted),
        Err(AttestationRefusal::Stopped)
    );
    assert_eq!(scene.model.project().objects.len(), 1);
    // Stop is idempotent and quiet the second time.
    let again = scene.adapter.stop(&mut scene.model);
    assert!(again.effects.is_empty());
}

#[test]
fn object_journal_image_sighting_capacity() {
    // Two sightings fit; the third image is untrackable: its record
    // is refused and the image tainted, while tracked images stay
    // useful.
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 8,
            thread_floors: 8,
            refused_begins: 8,
            domain_keys: 8,
            image_sightings: 2,
        },
    );
    let create = function_id("C_CreateObject");
    let getinfo = function_id("C_GetInfo");
    let anchor = begin_bytes(1, 1, create, 0);
    let mut first = ordinary_for(&anchor, 0);
    first.slot = 99;
    first.target_function = getinfo;
    assert_eq!(
        scene.ingest_ordinary(first),
        JournalDisposition::OrdinaryCounted
    );
    let image_b = ImageIdentity {
        task_cookie: COOKIE + 11,
        exec_id: EXEC,
    };
    let mut second = ordinary_for(&anchor, 0);
    second.slot = 99;
    second.image = image_b;
    second.target_function = getinfo;
    assert_eq!(
        scene.ingest_ordinary(second),
        JournalDisposition::OrdinaryCounted
    );
    let image_c = ImageIdentity {
        task_cookie: COOKIE + 12,
        exec_id: EXEC,
    };
    let mut third = ordinary_for(&anchor, 0);
    third.slot = 99;
    third.image = image_c;
    third.target_function = getinfo;
    assert_eq!(scene.ingest_ordinary(third), JournalDisposition::Refused);
    let mut other = AttestationFixture::new(image_c);
    assert_eq!(
        scene.adapter.attest_key(&other.admit()),
        Err(AttestationRefusal::ImageTainted)
    );
    // A journal record for a fourth image refuses the same way,
    // before any dispatch.
    let fourth = begin_bytes_image(5, 1, create, 0, (COOKIE + 13, EXEC));
    assert_eq!(scene.ingest(&fourth), JournalDisposition::Refused);
    // Tracked images still attest and seal.
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(
        &begin,
        p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE,
        0,
        ENTRY_NS + 50,
    ));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("tracked image seals under a full table");
}

#[test]
fn object_journal_void_fence_is_monotonic() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // An unregistered key fences adapter-side only: the void reports
    // no model effects, and births below the fence refuse.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let malformed = JournalAuditReceipt::scripted(
        7,
        7,
        None,
        1,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    let failure = scene
        .seal_explicit(
            &malformed,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("malformed tick refuses");
    assert_eq!(failure.gap, JournalGap::Malformed);
    assert!(failure.effects.effects.is_empty());
    let fence = scene.adapter.consumed_through;
    assert_eq!(fence, 2);
    let below = BootstrapReceipt::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence - 1,
        scene.closure_generation(),
    );
    let audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &audit,
            &below,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&below),
        )
        .expect_err("birth below the fence refuses");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);

    // A second void raises the fence; resumption names the latest
    // one, and floors survive the void.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal registers");
    let malformed = JournalAuditReceipt::scripted(
        7,
        7,
        None,
        1,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    let frontier = scene.adapter.consumed_frontier();
    let failure = scene
        .seal_explicit(
            &malformed,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("first void refuses");
    assert_eq!(failure.gap, JournalGap::Malformed);
    assert!(has_effect(&failure.effects, "retired"));
    scene.ingest(&begin_bytes(1, 2, create, 0));
    let malformed = JournalAuditReceipt::scripted(
        7,
        7,
        None,
        1,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    let frontier = scene.adapter.consumed_frontier();
    assert_eq!(scene.adapter.consumed_through, 3);
    let failure = scene
        .seal_explicit(
            &malformed,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("second void refuses");
    assert_eq!(failure.gap, JournalGap::Malformed);
    let below = BootstrapReceipt::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        2,
        scene.closure_generation(),
    );
    let audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &audit,
            &below,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&below),
        )
        .expect_err("birth below the latest fence refuses");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
    let fresh = begin_bytes(1, 9, create, 0);
    scene.ingest(&fresh);
    scene.ingest(&end_bytes(&fresh, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    // The voids cleared admission claims: re-attest for the new history.
    scene.attest();
    let resume = BootstrapReceipt::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        3,
        scene.closure_generation(),
    );
    let success = scene.seal(&resume).expect("resumption names the fence");
    assert_eq!(success.prefix.birth_cut(), 3);
    assert_eq!(success.prefix.bootstrap_cut(), Some(4));
    assert_eq!(success.prefix.settled().len(), 1);
}

#[test]
fn object_journal_birth_after_h3_void_respects_fence() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // An H3 loss voids the registered key. A later birth for a key
    // that did not exist at the void, naming a cut below the void,
    // must refuse: its claimed-complete interval includes the loss.
    // Absence resumption exactly at the fence stays sound.
    let mut scene = Scene::new(image_default());
    let y_proof = scene.attest();
    let create = function_id("C_CreateObject");
    let y_begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&y_begin);
    scene.ingest(&end_bytes(&y_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    // Shed call for X: observed (ordinal 3) while X's key is
    // unregistered, then lost to the H3 void below.
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
    assert_eq!(scene.adapter.consumed_through, 3);
    let y_bootstrap = scene.bootstrap(y_proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    let failure = scene
        .seal_explicit(
            &loss,
            &y_bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&y_bootstrap),
        )
        .expect_err("H3 loss voids");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    assert_eq!(failure.h3_voided, Some(6));
    // New history for X above the void: ordinals 4-5.
    let x_begin = begin_bytes_image(2, 1, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest(&x_begin);
    let x_end = end_bytes(&x_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60);
    assert_eq!(scene.ingest(&x_end), JournalDisposition::EndStaged);
    // X's key is bound only after the void.
    let mut x_fixture = AttestationFixture::new(x_image);
    let x_proof = scene.admit_other_end(&mut x_fixture, "C_CreateObject", &x_end);
    // An exec-marker birth below the fence refuses at attestation.
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                x_proof,
                BirthKind::ExecMarker,
                0,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::BelowVoidFence)
    );
    // The seal refuses the same cut even when attestation is bypassed.
    let scripted = BootstrapReceipt::scripted(
        x_proof,
        BirthKind::ExecMarker,
        0,
        scene.closure_generation(),
    );
    let audit = scene.audit();
    let frontier = scene.adapter.consumed_frontier();
    let refused = scene
        .seal_explicit(
            &audit,
            &scripted,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&scripted),
        )
        .expect_err("seal below the fence refuses");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
    // Absence below the fence refuses as well.
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                x_proof,
                BirthKind::AbsenceAppearance,
                0,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::BelowVoidFence)
    );
    // Absence exactly at the fence resumes and seals the new history.
    let resume = BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(
            x_proof,
            BirthKind::AbsenceAppearance,
            3,
            scene.closure_generation(),
        ),
    )
    .expect("absence at the fence attests");
    let success = scene.seal(&resume).expect("absence at the fence seals");
    assert_eq!(success.prefix.settled().len(), 1);
}

/// A pending key hit by H3 loss degrades to a named per-key gap
/// instead of voiding the whole view with no per-key accounting.
/// Twin for the stub-provider live repro (147/147 joined, yet
/// void_audit=1 H3Loss keys_total=1 keys_pending=1 r4 zeros v1
/// unavailable 0 rows; SoftHSM control yields v7 rows): one
/// never-sealed key, one H3 loss, staged history present.
#[test]
fn object_journal_pending_key_h3_loss_degrades_per_key() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let before = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        (before.keys_total, before.keys_pending),
        (1, 1),
        "one attested-but-unsealed key pends before the loss"
    );
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    let failure = scene
        .seal_explicit(
            &loss,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("H3 loss refuses the pending key");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        (after.void_audit, after.audit_h3_loss),
        (1, 1),
        "the audit void still counts for safety"
    );
    assert_eq!(
        (after.keys_total, after.keys_pending),
        (1, 1),
        "the single key stays pending, never refused or tainted"
    );
    let projected = scene.model.project();
    assert!(
        projected.gap(super::ObjectGap::OutcomeLost) >= 1,
        "the pending key's loss lands as a named per-key model gap, not a silent whole-view void"
    );
}

#[test]
fn h3_loss_counts_each_affected_key_exactly_once() {
    // One H3 loss increments OutcomeLost exactly once per affected
    // key, whether the key is genuinely unregistered (never
    // sealed) or registered with cleared bootstrap pins (reseed
    // cleared them, so the key reads pending but already holds a
    // model domain). Counting through both the registered fence
    // pass and the pending pass would overstate the loss.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    // Genuinely unregistered: never sealed, so only the pending
    // pass can count it.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let before = scene.model.project().gap(super::ObjectGap::OutcomeLost);
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    let failure = scene
        .seal_explicit(
            &loss,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("H3 loss refuses the pending key");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    assert_eq!(
        scene.model.project().gap(super::ObjectGap::OutcomeLost) - before,
        1,
        "one unregistered key counts exactly one loss"
    );
    // Registered with cleared pins: sealed once (model domain
    // held), then the production reseed primitive cleared its
    // pins, so it reads pending and registered at once.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal registers");
    scene.adapter.clear_bootstraps_for_reseed(COOKIE, EXEC);
    let state = scene.adapter.keys.get(&proof.key).expect("sealed key");
    assert!(
        state.bootstraps.is_empty() && state.model_registered,
        "the key reads pending and registered after the reseed clear"
    );
    let frontier = scene.adapter.consumed_frontier();
    let before = scene.model.project().gap(super::ObjectGap::OutcomeLost);
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    let failure = scene
        .seal_explicit(
            &loss,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("H3 loss refuses the cleared-pin key");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    assert_eq!(
        scene.model.project().gap(super::ObjectGap::OutcomeLost) - before,
        1,
        "one cleared-pin registered key counts exactly one loss"
    );
}

/// A novelty-broken birth reseeds only when its pre-cut history is
/// fenced and its image is clean: after an H3 void, the same image
/// (old affecting history at/below the fence, never tainted) may
/// fall back to attach-observed at a new cut; an untracked image, a
/// tainted image, or unfenced pre-cut history (no void yet) never
/// reseeds — the shed-then-bind refusal without a lift stays.
#[test]
fn object_journal_novelty_broken_reseed_needs_fenced_clean_history() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new(image_default());
    let y_proof = scene.attest();
    let create = function_id("C_CreateObject");
    let y_begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&y_begin);
    scene.ingest(&end_bytes(&y_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    // Unfenced pre-cut history never reseeds (no void yet).
    assert!(
        !scene.adapter.novelty_broken_reseed_eligible((COOKIE, EXEC)),
        "unfenced pre-cut history never reseeds"
    );
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
    assert_eq!(scene.adapter.consumed_through, 3);
    let y_bootstrap = scene.bootstrap(y_proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    scene
        .seal_explicit(
            &loss,
            &y_bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&y_bootstrap),
        )
        .expect_err("H3 loss voids");
    // Fenced clean history reseeds: the same image and the shed
    // image both sit at/below the fence with no taint.
    assert!(
        scene.adapter.novelty_broken_reseed_eligible((COOKIE, EXEC)),
        "fenced clean history reseeds"
    );
    assert!(
        scene
            .adapter
            .novelty_broken_reseed_eligible((x_image.task_cookie, x_image.exec_id)),
        "a fenced shed image reseeds"
    );
    // An untracked image never reseeds.
    assert!(
        !scene
            .adapter
            .novelty_broken_reseed_eligible((COOKIE + 99, EXEC)),
        "an untracked image never reseeds"
    );
    // A tainted image never reseeds, even when fenced.
    scene.adapter.taint_image_for_test((COOKIE, EXEC));
    assert!(
        !scene.adapter.novelty_broken_reseed_eligible((COOKIE, EXEC)),
        "a tainted image never reseeds"
    );
}

#[test]
fn object_journal_reseed_eligible_with_post_void_affecting_call_still_uncovered() {
    // Eligibility compares only the image's FIRST affecting call
    // against the void watermark: an affecting call staged after
    // the void but before any new cut does not change the answer.
    // That coarseness is safe because the fallback birth's seal
    // still refuses uncovered staged history (birth_covers_staged):
    // the eligibility gate admits the attempt, the seal gates the
    // proof.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new(image_default());
    let y_proof = scene.attest();
    let create = function_id("C_CreateObject");
    let y_begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&y_begin);
    scene.ingest(&end_bytes(&y_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let y_bootstrap = scene.bootstrap(y_proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    scene
        .seal_explicit(
            &loss,
            &y_bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&y_bootstrap),
        )
        .expect_err("H3 loss voids");
    let fence = scene.adapter.voided_through_for_test();
    assert!(
        scene.adapter.novelty_broken_reseed_eligible((COOKIE, EXEC)),
        "precondition: fenced clean history reseeds"
    );
    // An affecting call after the void but before any new cut.
    let late = begin_bytes(2, 1, create, 0);
    assert_eq!(scene.ingest(&late), JournalDisposition::BeginAdmitted);
    scene.ingest(&end_bytes(&late, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.attest_function("C_CreateObject");
    scene.prepare_claims();
    assert!(
        scene.adapter.consumed_through > fence,
        "precondition: the late call sits above the void watermark"
    );
    assert!(
        scene.adapter.novelty_broken_reseed_eligible((COOKIE, EXEC)),
        "a post-void affecting call does not change eligibility"
    );
    let live = scene.adapter.live_keys_for_image((COOKIE, EXEC));
    assert!(
        !scene.adapter.birth_covers_staged(
            y_proof.key,
            &live,
            (COOKIE, EXEC),
            scene.adapter.consumed_through,
        ),
        "the staged post-void history still blocks any seal at/above it"
    );
}

#[test]
fn object_journal_seal_below_fence_counts_ending() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Failure twin: a seal whose receipt cut sits below the void fence
    // refuses as BootstrapMismatch through the fence arm and counts
    // exactly one below-fence ending. Setup mirrors
    // object_journal_birth_after_h3_void_respects_fence, which is known
    // to reach the fence check with an otherwise-valid receipt.
    let mut scene = Scene::new(image_default());
    let y_proof = scene.attest();
    let create = function_id("C_CreateObject");
    let y_begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&y_begin);
    scene.ingest(&end_bytes(&y_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
    assert_eq!(scene.adapter.consumed_through, 3);
    let y_bootstrap = scene.bootstrap(y_proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    let failure = scene
        .seal_explicit(
            &loss,
            &y_bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&y_bootstrap),
        )
        .expect_err("H3 loss voids");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    let x_begin = begin_bytes_image(2, 1, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest(&x_begin);
    let x_end = end_bytes(&x_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60);
    assert_eq!(scene.ingest(&x_end), JournalDisposition::EndStaged);
    let mut x_fixture = AttestationFixture::new(x_image);
    let x_proof = scene.admit_other_end(&mut x_fixture, "C_CreateObject", &x_end);
    assert_eq!(
        scene.adapter.joint_void_diagnosis().seal_below_fence,
        0,
        "no below-fence seal has run yet"
    );
    let scripted = BootstrapReceipt::scripted(
        x_proof,
        BirthKind::ExecMarker,
        0,
        scene.closure_generation(),
    );
    let audit = scene.audit();
    let frontier = scene.adapter.consumed_frontier();
    let refused = scene
        .seal_explicit(
            &audit,
            &scripted,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&scripted),
        )
        .expect_err("seal below the fence refuses");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
    assert_eq!(
        scene.adapter.joint_void_diagnosis().seal_below_fence,
        1,
        "the fence arm counts its own ending"
    );
}

#[test]
fn object_journal_seal_at_fence_ignores_healthy_seal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Healthy twin: a seal whose receipt cut sits exactly at the void
    // fence seals successfully and counts no below-fence ending.
    let mut scene = Scene::new(image_default());
    let y_proof = scene.attest();
    let create = function_id("C_CreateObject");
    let y_begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&y_begin);
    scene.ingest(&end_bytes(&y_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
    assert_eq!(scene.adapter.consumed_through, 3);
    let y_bootstrap = scene.bootstrap(y_proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    let _ = scene
        .seal_explicit(
            &loss,
            &y_bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&y_bootstrap),
        )
        .expect_err("H3 loss voids");
    let x_begin = begin_bytes_image(2, 1, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest(&x_begin);
    let x_end = end_bytes(&x_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60);
    assert_eq!(scene.ingest(&x_end), JournalDisposition::EndStaged);
    let mut x_fixture = AttestationFixture::new(x_image);
    let x_proof = scene.admit_other_end(&mut x_fixture, "C_CreateObject", &x_end);
    let resume = BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(
            x_proof,
            BirthKind::AbsenceAppearance,
            3,
            scene.closure_generation(),
        ),
    )
    .expect("absence at the fence attests");
    let _ = scene.seal(&resume).expect("absence at the fence seals");
    assert_eq!(
        scene.adapter.joint_void_diagnosis().seal_below_fence,
        0,
        "a healthy at-fence seal counts no below-fence ending"
    );
}

#[test]
fn object_journal_audit_void_counts_audit_not_breaks() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Failure twin: an H3-loss seal refusal voids through reject_audit
    // (fence plus dropped staged custody) and counts exactly one audit
    // void, leaving both break counters at zero. Setup mirrors
    // object_journal_seal_below_fence_counts_ending through the void.
    let mut scene = Scene::new(image_default());
    let y_proof = scene.attest();
    let create = function_id("C_CreateObject");
    let y_begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&y_begin);
    scene.ingest(&end_bytes(&y_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
    assert_eq!(scene.adapter.consumed_through, 3);
    let y_bootstrap = scene.bootstrap(y_proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    let failure = scene
        .seal_explicit(
            &loss,
            &y_bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&y_bootstrap),
        )
        .expect_err("H3 loss voids");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        (after.void_audit, after.break_dispose, after.break_ingest),
        (1, 0, 0),
        "the audit void counts as audit, never as a break"
    );
}

#[test]
fn object_journal_audit_void_split_counts_each_subcause() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Scope-round instrumentation: each reject_audit void gap counts in
    // its own split bucket. One fresh scene per gap; the H3Loss leg
    // mirrors object_journal_audit_void_counts_audit_not_breaks (shed
    // setup plus scripted_h0 loss), the rest use the minimal seal setup
    // since the audit check voids before any domain check runs.
    fn split(scene: &Scene) -> (u64, u64, u64, u64, u64, u64, u64, u64, u64) {
        let after = scene.adapter.joint_void_diagnosis();
        (
            after.audit_fault_changed_chain,
            after.audit_fault_changed_reread,
            after.audit_h3_loss,
            after.audit_discarded,
            after.audit_malformed,
            after.audit_counter_unprovable,
            after.audit_fault_unreadable,
            after.audit_resource_unavailable,
            after.void_audit,
        )
    }
    // (gap, craft): craft mutates a clean scene audit into this gap's
    // evidence. FaultChanged moves within one collection (chain).
    type AuditCraft = fn(&mut JournalAuditReceipt);
    let cases: [(JournalGap, AuditCraft); 6] = [
        (JournalGap::FaultChanged, |audit| audit.fault_after = 8),
        (JournalGap::Malformed, |audit| audit.malformed_delta = 1),
        (JournalGap::Discarded, |audit| audit.discarded_delta = 1),
        (JournalGap::CounterUnprovable, |audit| {
            audit.counter_error = true
        }),
        (JournalGap::FaultUnreadable, |audit| {
            audit.fault_error = Some(FaultReadError::Unreadable)
        }),
        (JournalGap::ResourceUnavailable, |audit| {
            audit.resource_refused = true
        }),
    ];
    for (gap, craft) in cases {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
        let bootstrap = scene.bootstrap(proof, 0);
        let frontier = scene.adapter.consumed_frontier();
        let mut audit = scene.audit();
        craft(&mut audit);
        let failure = scene
            .seal_explicit(
                &audit,
                &bootstrap,
                frontier,
                SessionBirthEvidence::scripted_for_receipt(&bootstrap),
            )
            .expect_err("crafted audit evidence voids");
        assert_eq!(failure.gap, gap, "the crafted evidence names its gap");
        let expected = match gap {
            JournalGap::FaultChanged => (1, 0, 0, 0, 0, 0, 0, 0, 1),
            JournalGap::Malformed => (0, 0, 0, 0, 1, 0, 0, 0, 1),
            JournalGap::Discarded => (0, 0, 0, 1, 0, 0, 0, 0, 1),
            JournalGap::CounterUnprovable => (0, 0, 0, 0, 0, 1, 0, 0, 1),
            JournalGap::FaultUnreadable => (0, 0, 0, 0, 0, 0, 1, 0, 1),
            JournalGap::ResourceUnavailable => (0, 0, 0, 0, 0, 0, 0, 1, 1),
            _ => unreachable!("table holds void gaps only"),
        };
        assert_eq!(
            split(&scene),
            expected,
            "the {gap:?} void counts in its own bucket only"
        );
    }
    // H3Loss needs the shed setup plus a scripted loss barrier.
    let mut scene = Scene::new(image_default());
    let y_proof = scene.attest();
    let create = function_id("C_CreateObject");
    let y_begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&y_begin);
    scene.ingest(&end_bytes(&y_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
    let y_bootstrap = scene.bootstrap(y_proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    let failure = scene
        .seal_explicit(
            &loss,
            &y_bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&y_bootstrap),
        )
        .expect_err("H3 loss voids");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    assert_eq!(
        split(&scene),
        (0, 0, 1, 0, 0, 0, 0, 0, 1),
        "the H3Loss void counts in its own bucket only"
    );
}

#[test]
fn object_journal_audit_void_fault_changed_split_pins_chain_vs_reread() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // The FaultChanged site split: a move the collection audit sees
    // (within one collection or between two) counts as chain, while a
    // move only the seal-time re-read sees counts as reread. Clean
    // moves absorb (no void); only denied moves (in-bracket,
    // regressed) void and count the void split. The seal-path
    // re-read shape (baseline pinned, audit clean, cell moved) is
    // pinned end-to-end by the fanout twin; here the audit-time
    // re-read plus both chain shapes land through real seals.
    fn split(scene: &Scene) -> (u64, u64, u64) {
        let after = scene.adapter.joint_void_diagnosis();
        (
            after.audit_fault_changed_chain,
            after.audit_fault_changed_reread,
            after.void_audit,
        )
    }
    fn absorbed(scene: &Scene) -> (u64, u64) {
        (
            scene.adapter.audit_fault_absorbed_chain,
            scene.adapter.audit_fault_absorbed_reread,
        )
    }
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    assert_eq!(scene.adapter.last_fault, Some(7));
    // Chain between collections: the audit opens where the last seal did
    // not close.
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.fault_before = 8;
    reaudit.fault_after = 8;
    let failure = scene
        .seal_explicit(
            &reaudit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("between-collection move waits past its absorb");
    assert_eq!(failure.gap, JournalGap::BoundNotReady);
    assert_eq!(
        absorbed(&scene),
        (1, 0),
        "the between-collection move absorbs as chain"
    );
    assert_eq!(split(&scene), (0, 0, 0), "the absorb voids nothing");
    // Audit-time re-read on the pinned baseline: the collection is clean
    // but the seal-time cell already moved.
    assert_eq!(scene.adapter.last_fault, Some(8));
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.fault_before = 8;
    reaudit.fault_after = 8;
    let moved = ScriptedFaultCell::steady(9);
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect_err("seal-time move waits past its absorb");
    assert_eq!(failure.gap, JournalGap::BoundNotReady);
    assert_eq!(
        absorbed(&scene),
        (1, 1),
        "the seal-time move absorbs as reread beside the chain absorb"
    );
    assert_eq!(split(&scene), (0, 0, 0), "the absorb voids nothing");
    // Audit-time re-read on a fresh baseline: no pinned epoch, same
    // absorb bucket, and the fresh key converts past it.
    let mut fresh = Scene::new(image_default());
    let proof = fresh.attest();
    let begin = begin_bytes(1, 1, create, 0);
    fresh.ingest(&begin);
    fresh.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = fresh.bootstrap(proof, 0);
    let frontier = fresh.adapter.consumed_frontier();
    let audit = fresh.audit();
    let moved = ScriptedFaultCell::steady(8);
    fresh
        .adapter
        .seal(
            &mut fresh.model,
            &audit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect("seal-time move absorbs and converts on a fresh baseline");
    assert_eq!(
        absorbed(&fresh),
        (0, 1),
        "the fresh-baseline re-read absorbs as reread, not chain"
    );
    assert_eq!(split(&fresh), (0, 0, 0), "the absorb voids nothing");
    assert_eq!(fresh.adapter.last_fault, Some(8));
    // Denied moves still void and count the void split: an
    // in-bracket move voids as chain.
    let frontier = scene.adapter.consumed_frontier();
    let bracket = JournalAuditReceipt::scripted(
        9,
        10,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    let failure = scene
        .seal_explicit(
            &bracket,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("in-bracket move voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    assert_eq!(
        split(&scene),
        (1, 0, 1),
        "the in-bracket move voids as chain"
    );
    assert_eq!(absorbed(&scene), (1, 1), "the void absorbs nothing");
    assert_eq!(scene.adapter.last_fault, Some(10));
    // A regressed seal-time cell voids as reread without moving
    // the pin back.
    let frontier = scene.adapter.consumed_frontier();
    let audit = JournalAuditReceipt::scripted(
        10,
        10,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    let regressed = ScriptedFaultCell::steady(9);
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &audit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &regressed,
        )
        .expect_err("regressed cell voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    assert_eq!(
        split(&scene),
        (1, 1, 2),
        "the regressed move voids as reread beside the chain void"
    );
    assert_eq!(absorbed(&scene), (1, 1), "the void absorbs nothing");
    assert_eq!(scene.adapter.last_fault, Some(10));
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        after.audit_fault_changed_chain
            + after.audit_fault_changed_reread
            + after.audit_h3_loss
            + after.audit_discarded
            + after.audit_malformed
            + after.audit_counter_unprovable
            + after.audit_fault_unreadable
            + after.audit_resource_unavailable,
        after.void_audit,
        "the split buckets sum to the audit-void total"
    );
}

#[test]
fn seal_post_collection_reread_absorbs_without_void() {
    // A seal-time fault move outside a clean collection bracket is a
    // post-collection fault: the collected interval is proved by its
    // bracket, so the seal absorbs the move (re-baseline, trip the
    // absence chain) and converts instead of voiding staged proof.
    // No void bucket counts it: absorbs are not voids.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    assert_eq!(scene.adapter.last_fault, Some(7));
    // New history under a clean bracket; the seal-time cell moved
    // after the collection closed.
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let reaudit = scene.audit();
    let moved = ScriptedFaultCell::steady(9);
    let success = scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect("post-collection reread absorbs");
    assert_eq!(success.prefix.settled().len(), 1);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 0, "absorb voids nothing");
    assert_eq!(
        after.audit_fault_changed_reread, 0,
        "absorbs count no void bucket"
    );
    assert_eq!(scene.adapter.last_fault, Some(9));
    assert!(
        scene.adapter.last_audit_failure.is_some(),
        "absorb still trips the absence chain"
    );
    assert_eq!(scene.adapter.voided_through_for_test(), 0);
}

#[test]
fn seal_between_collection_fault_absorbs_without_void() {
    // Chain twin of the reread absorb above: a fault that landed
    // between two collections (clean bracket, baseline behind) is
    // post-collection too, so the seal adopts the new era and
    // converts instead of voiding.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.fault_before = 8;
    reaudit.fault_after = 8;
    let success = scene
        .seal_explicit(
            &reaudit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect("between-collection fault absorbs");
    assert_eq!(success.prefix.settled().len(), 1);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 0, "absorb voids nothing");
    assert_eq!(
        after.audit_fault_changed_chain, 0,
        "absorbs count no void bucket"
    );
    assert_eq!(scene.adapter.last_fault, Some(8));
    assert!(
        scene.adapter.last_audit_failure.is_some(),
        "absorb still trips the absence chain"
    );
    assert_eq!(scene.adapter.voided_through_for_test(), 0);
}

#[test]
fn repeat_fault_observation_absorbs_silently() {
    // A second seal observing an already-absorbed fault era (stale
    // bracket, cell steady at the absorbed era) absorbs silently:
    // no void, no re-trip, no bucket.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let reaudit = scene.audit();
    let moved = ScriptedFaultCell::steady(9);
    scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect("first observation absorbs");
    let tripped = scene.adapter.last_audit_failure;
    assert_eq!(scene.adapter.last_fault, Some(9));
    scene.attest();
    let again = begin_bytes(1, 3, create, 0);
    scene.ingest(&again);
    scene.ingest(&end_bytes(&again, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let stale = scene.audit();
    let steady = ScriptedFaultCell::steady(9);
    let success = scene
        .adapter
        .seal(
            &mut scene.model,
            &stale,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &steady,
        )
        .expect("repeat observation absorbs");
    assert_eq!(success.prefix.settled().len(), 1);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 0, "absorbs void nothing");
    assert_eq!(
        (
            after.audit_fault_changed_chain,
            after.audit_fault_changed_reread
        ),
        (0, 0),
        "absorbs count no void bucket"
    );
    assert_eq!(scene.adapter.last_audit_failure, tripped);
}

#[test]
fn seal_post_collection_absorb_counts_reread() {
    // Reread absorb counting: a seal-time fault move outside a clean
    // collection bracket absorbs and counts the reread absorb bucket
    // (diagnostic-only, outside the void sum); void buckets stay 0.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let reaudit = scene.audit();
    let moved = ScriptedFaultCell::steady(9);
    scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect("post-collection reread absorbs");
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 0, "absorb voids nothing");
    assert_eq!(
        after.audit_fault_changed_reread, 0,
        "absorbs count no void bucket"
    );
    assert_eq!(
        after.audit_fault_absorbed_reread, 1,
        "the reread absorb counts"
    );
    assert_eq!(
        after.audit_fault_absorbed_chain, 0,
        "no chain absorb happened"
    );
}

#[test]
fn seal_between_collection_absorb_counts_chain() {
    // Chain absorb counting: a fault that landed between two
    // collections absorbs and counts the chain absorb bucket;
    // the reread bucket stays 0.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.fault_before = 8;
    reaudit.fault_after = 8;
    scene
        .seal_explicit(
            &reaudit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect("between-collection fault absorbs");
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 0, "absorb voids nothing");
    assert_eq!(
        after.audit_fault_changed_chain, 0,
        "absorbs count no void bucket"
    );
    assert_eq!(
        after.audit_fault_absorbed_chain, 1,
        "the chain absorb counts"
    );
    assert_eq!(
        after.audit_fault_absorbed_reread, 0,
        "no reread absorb happened"
    );
}

#[test]
fn repeat_fault_observation_absorb_counts_once() {
    // An absorb counts a distinct fault move once (ruling R-C): a
    // second seal observing an already-absorbed fault era absorbs
    // silently (no void, no re-trip) and counts nothing new —
    // neither reread nor chain — even though it observes a stale
    // bracket against the pinned baseline.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let reaudit = scene.audit();
    let moved = ScriptedFaultCell::steady(9);
    scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect("first observation absorbs");
    assert_eq!(
        scene
            .adapter
            .joint_void_diagnosis()
            .audit_fault_absorbed_reread,
        1,
        "the first absorb counts"
    );
    let tripped = scene.adapter.last_audit_failure;
    scene.attest();
    let again = begin_bytes(1, 3, create, 0);
    scene.ingest(&again);
    scene.ingest(&end_bytes(&again, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let stale = scene.audit();
    let steady = ScriptedFaultCell::steady(9);
    scene
        .adapter
        .seal(
            &mut scene.model,
            &stale,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &steady,
        )
        .expect("repeat observation absorbs");
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 0, "absorbs void nothing");
    assert_eq!(
        after.audit_fault_absorbed_reread, 1,
        "the first absorb stays counted"
    );
    assert_eq!(
        after.audit_fault_absorbed_chain, 0,
        "the stale-bracket repeat counts nothing new"
    );
    assert_eq!(scene.adapter.last_audit_failure, tripped);
}

#[test]
fn post_absorb_absence_birth_refuses_until_void() {
    // Absorb/rebirth interplay pin (fail-closed): an absorb trips the
    // absence chain without fencing, so an AbsenceAppearance birth for
    // a pre-absorb sighting refuses AbsenceUnproven until a later void
    // fences above the trip. The control birth below proves the same
    // rebirth works before the absorb; the absorb seal itself refuses
    // (its own trip vetoes its reconversion re-verify) and the later
    // birth refuses too. Whether the veto is the intended contract
    // awaits an owner ruling; this twin fixes the current refusal.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    // H3-loss void: fences every key without invalidating the stream.
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    scene
        .seal_explicit(
            &loss,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("H3 loss voids");
    let fence = scene.adapter.consumed_through;
    // Control: the post-void rebirth births above the fence while no
    // absorb tripped past it.
    let mut other = AttestationFixture::new(image_default());
    let rebirth = scene
        .adapter
        .attest_key(&other.admit())
        .expect("fenced sibling rebirths");
    let control = SessionBirthGrant::scripted(
        rebirth,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    BootstrapReceipt::attest(&scene.adapter, &control).expect("rebirth births pre-absorb");
    // Post-void history, then a between-collection fault in the same
    // seal: the audit absorbs (tripping past the fence) and the seal's
    // own reconversion re-verify refuses the tripped chain.
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let tripped_through = scene.adapter.consumed_through;
    assert!(
        tripped_through > fence,
        "the absorb trips past the void fence"
    );
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let resume = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let failure = scene
        .seal_at(&resume, 8)
        .expect_err("the absorb vetoes its own reconversion");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    assert_eq!(scene.adapter.last_fault, Some(8));
    assert_eq!(
        scene.adapter.last_audit_failure,
        Some(tripped_through),
        "the absorb trips the chain past the fence"
    );
    assert_eq!(
        scene.adapter.joint_void_diagnosis().void_audit,
        1,
        "the absorb voids nothing itself"
    );
    assert_eq!(
        scene
            .adapter
            .joint_void_diagnosis()
            .audit_fault_absorbed_chain,
        1,
        "the vetoing absorb counts its site"
    );
    assert_eq!(
        scene.adapter.voided_through_for_test(),
        fence,
        "the absorb fences nothing"
    );
    // The veto persists for later births until a void fences above it.
    let vetoed = SessionBirthGrant::scripted(
        rebirth,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    assert_eq!(
        BootstrapReceipt::attest(&scene.adapter, &vetoed),
        Err(BirthRefusal::AbsenceUnproven),
        "post-absorb rebirth refuses until the next void"
    );
}

#[test]
fn seal_huge_fault_cell_saturates_without_absorb() {
    // Saturation-guard symmetry: a seal-time cell reading above the u32
    // domain is a broken reader (production maps it to Saturated), so
    // the collection audit refuses FaultSaturated instead of letting
    // the absorb mistake the huge epoch for a post-collection move.
    // Mirrors the seal_in_audit guard on the domain leg.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    struct RawHugeCell(u64);
    impl FaultEpoch for RawHugeCell {
        fn fault_epoch(&self) -> Result<u64, FaultReadError> {
            Ok(self.0)
        }
    }

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let reaudit = scene.audit();
    let huge = RawHugeCell(u64::from(u32::MAX) + 1);
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &huge,
        )
        .expect_err("a saturated cell voids");
    assert_eq!(failure.gap, JournalGap::FaultSaturated);
    assert!(
        scene.adapter.stopped,
        "saturation stops the adapter like the domain leg"
    );
}

#[test]
fn seal_regressed_fault_cell_still_voids() {
    // Fail-closed twin of the absorbs above: a seal-time cell
    // reading below the pinned baseline is a broken reader (the
    // native cell never regresses), so the seal still voids.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    let frontier = scene.adapter.consumed_frontier();
    let reaudit = scene.audit();
    let regressed = ScriptedFaultCell::steady(5);
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &regressed,
        )
        .expect_err("regressed cell voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 1);
}

#[test]
fn seal_chain_plus_discard_voids_with_discard() {
    // Mixed chain + discard: a between-collection fault move must not
    // absorb across a reader-consumed discard. The discard is lost
    // history with its own named gap and fence; the absorb must deny
    // and the seal must void with Discarded (never Ok).
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    assert_eq!(scene.adapter.last_fault, Some(7));
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.fault_before = 8;
    reaudit.fault_after = 8;
    reaudit.discarded_delta = 1;
    let failure = scene
        .seal_explicit(
            &reaudit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("chain plus discard must not absorb");
    assert_eq!(failure.gap, JournalGap::Discarded);
    assert!(failure.fence.is_some(), "the discard void fences");
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 1, "the discard voids");
    assert_eq!(after.audit_discarded, 1, "the named discard bucket counts");
    assert_eq!(
        after.audit_fault_absorbed_chain, 0,
        "no chain absorb across a discard"
    );
    assert_eq!(
        after.audit_fault_absorbed_reread, 0,
        "no reread absorb across a discard"
    );
}

#[test]
fn seal_chain_plus_malformed_voids_with_malformed() {
    // Mixed chain + malformed: like the discard twin above, a
    // malformed record denies the chain absorb and voids with its
    // own named gap.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.fault_before = 8;
    reaudit.fault_after = 8;
    reaudit.malformed_delta = 1;
    let failure = scene
        .seal_explicit(
            &reaudit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("chain plus malformed must not absorb");
    assert_eq!(failure.gap, JournalGap::Malformed);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 1);
    assert_eq!(after.audit_malformed, 1);
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
}

#[test]
fn seal_chain_plus_counter_voids_with_counter() {
    // Mixed chain + counter: an unprovable counter denies the chain
    // absorb and voids with CounterUnprovable.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.fault_before = 8;
    reaudit.fault_after = 8;
    reaudit.counter_error = true;
    let failure = scene
        .seal_explicit(
            &reaudit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("chain plus counter must not absorb");
    assert_eq!(failure.gap, JournalGap::CounterUnprovable);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 1);
    assert_eq!(after.audit_counter_unprovable, 1);
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
}

#[test]
fn seal_reread_plus_h3_loss_voids_with_h3_loss() {
    // Mixed reread + H3 loss: a seal-time fault move must not absorb
    // across lost H3 history. The loss voids with H3Loss, fences at
    // the consumed watermark and acknowledges H0 below it.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.h0_below = 8;
    reaudit.h3 = H3DispositionEvidence::scripted_loss(7);
    let moved = ScriptedFaultCell::steady(8);
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect_err("reread plus H3 loss must not absorb");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    assert!(failure.fence.is_some(), "the H3 loss void fences");
    assert_eq!(
        failure.h3_voided,
        Some(8),
        "the void acknowledges H0 below the watermark"
    );
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 1);
    assert_eq!(after.audit_h3_loss, 1);
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
}

#[test]
fn seal_reread_plus_h3_pending_refuses_without_void() {
    // Mixed reread + H3 pending: undisposed H3 history denies the
    // reread absorb and refuses with H3Pending (no void, no fence).
    // The frame keeps its staged custody: a clean retry seals the
    // same inputs, proving the first attempt converted nothing.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.h0_below = 8;
    reaudit.h3 = H3DispositionEvidence::scripted_clean_pending(3, Some(4));
    let moved = ScriptedFaultCell::steady(8);
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect_err("reread plus H3 pending must not absorb");
    assert_eq!(failure.gap, JournalGap::H3Pending);
    assert_eq!(failure.fence, None, "pending fences nothing");
    assert!(
        scene.adapter.last_audit_failure.is_some(),
        "audit-level pending trips the absence chain (domain-level would not)"
    );
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 0, "pending voids nothing");
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
    // Custody retained: the same frontier seals once H3 disposes.
    let clean = scene.audit();
    scene
        .seal_explicit(
            &clean,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect("kept inputs seal after H3 disposes");
}

#[test]
fn seal_reread_plus_h3_exhausted_stops() {
    // Mixed reread + H3 exhaustion: a dead H0 allocator denies the
    // absorb and stops the adapter (no future history certifies).
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.h3 = H3DispositionEvidence::scripted_exhausted();
    let moved = ScriptedFaultCell::steady(8);
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect_err("reread plus exhaustion must not absorb");
    assert_eq!(failure.gap, JournalGap::H3Exhausted);
    assert!(scene.adapter.stopped, "exhaustion stops the adapter");
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
}

#[test]
fn seal_reread_plus_resource_voids_with_resource() {
    // Mixed reread + resource refusal: the refused collection denies
    // the absorb and voids with ResourceUnavailable.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.resource_refused = true;
    let moved = ScriptedFaultCell::steady(8);
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect_err("reread plus resource must not absorb");
    assert_eq!(failure.gap, JournalGap::ResourceUnavailable);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 1);
    assert_eq!(after.audit_resource_unavailable, 1);
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
}

#[test]
fn seal_reread_plus_closure_refuses_without_void() {
    // Mixed reread + stale closure: a replaced endpoint set denies
    // the absorb and refuses with ClosureStale (no void).
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.closure_generation = reaudit.closure_generation.wrapping_add(1);
    let moved = ScriptedFaultCell::steady(8);
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect_err("reread plus stale closure must not absorb");
    assert_eq!(failure.gap, JournalGap::ClosureStale);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 0, "stale closure voids nothing");
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
}

#[test]
fn seal_chain_plus_saturation_stops_with_saturated() {
    // Chain-before-saturation priority: a between-collection move
    // must not shadow a broken seal-time reader. The saturation
    // stops the adapter with FaultSaturated (never FaultChanged,
    // never Ok).
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.fault_before = 8;
    reaudit.fault_after = 8;
    let saturated = ScriptedFaultCell::steady(u64::from(u32::MAX) + 1);
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &saturated,
        )
        .expect_err("chain plus saturation must stop");
    assert_eq!(failure.gap, JournalGap::FaultSaturated);
    assert!(
        scene.adapter.stopped,
        "saturation stops even with a moved chain"
    );
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
}

#[test]
fn seal_chain_plus_h3_pending_carries_native_baseline() {
    // Mixed chain + H3 pending: a between-collection fault move
    // must not strand the frame on a stale pin. The seal refuses
    // with H3Pending (no void, no fence, no absorbs) but carries
    // the audited close into the pin, so the exact continuation
    // can qualify once the live H0 producer owns its floor.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    assert_eq!(scene.adapter.last_fault, Some(7));
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.fault_before = 8;
    reaudit.fault_after = 8;
    reaudit.h0_below = 8;
    reaudit.h3 = H3DispositionEvidence::scripted_clean_pending(3, Some(4));
    let failure = scene
        .seal_explicit(
            &reaudit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("chain plus H3 pending must not absorb");
    assert_eq!(failure.gap, JournalGap::H3Pending);
    assert_eq!(failure.fence, None, "pending fences nothing");
    assert_eq!(
        scene.adapter.last_fault,
        Some(8),
        "the verified chain close rides the pending refusal"
    );
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 0, "pending voids nothing");
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
    // Custody retained: the same frontier seals at the carried
    // epoch once H3 disposes.
    let mut clean = scene.audit();
    clean.fault_before = 8;
    clean.fault_after = 8;
    scene
        .seal_explicit(
            &clean,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect("kept inputs seal at the carried epoch");
}

#[test]
fn seal_chain_h3_loss_then_pending_carries_baseline() {
    // Loss-then-pending at the new epoch: a chain collection at 8/8
    // refused for real H3 loss voids with H3Loss (fence, ack, pin
    // stays 7); the next genuinely pending collection at 8/8 must
    // not stick on the stale pin. It refuses with H3Pending and
    // carries 8, so the continuation can qualify without waiting
    // for the watchdog.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    assert_eq!(scene.adapter.last_fault, Some(7));
    // First quantum at the new epoch: real H3 loss.
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let mut loss_audit = scene.audit();
    loss_audit.fault_before = 8;
    loss_audit.fault_after = 8;
    loss_audit.h0_below = 8;
    loss_audit.h3 = H3DispositionEvidence::scripted_loss(7);
    let loss = scene
        .seal_explicit(
            &loss_audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("chain plus H3 loss must void");
    assert_eq!(loss.gap, JournalGap::H3Loss);
    assert!(loss.fence.is_some(), "the loss void fences");
    assert_eq!(loss.h3_voided, Some(8));
    assert_eq!(
        scene.adapter.last_fault,
        Some(7),
        "the loss void leaves the native pin for the pending carry"
    );
    // Second quantum at the same epoch: genuinely pending H3 with
    // a retained floor below the watermark.
    scene.attest();
    let again = begin_bytes(1, 3, create, 0);
    scene.ingest(&again);
    scene.ingest(&end_bytes(&again, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    scene.prepare_claims();
    let frontier2 = scene.adapter.consumed_frontier();
    let mut pending_audit = scene.audit();
    pending_audit.fault_before = 8;
    pending_audit.fault_after = 8;
    pending_audit.h0_below = 8;
    pending_audit.h3 = H3DispositionEvidence::scripted_clean_pending(7, Some(4));
    let pending = scene
        .seal_explicit(
            &pending_audit,
            &bootstrap,
            frontier2,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("chain plus H3 pending must not absorb");
    assert_eq!(pending.gap, JournalGap::H3Pending);
    assert_eq!(pending.fence, None, "pending fences nothing");
    assert_eq!(
        scene.adapter.last_fault,
        Some(8),
        "the pending refusal carries the verified chain close"
    );
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.audit_h3_loss, 1);
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
}

#[test]
fn seal_chain_h3_pending_distinguishes_later_reread_from_stale_bracket() {
    // Later-reread vs stale-bracket twins for the pending carry: the
    // seal-time cell reads 9 while the audited bracket is 8/8. A
    // forward bracket from pin 7 carries 8 into the pending refusal
    // (H3Pending, no fence, no ack, no absorbs); a stale bracket
    // behind pin 9 keeps its FaultChanged void (fence, one void, pin
    // stays 9). The steady-cell twins above cannot tell these apart.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    for (pin, gap, carried) in [
        (7, JournalGap::H3Pending, 8),
        (9, JournalGap::FaultChanged, 9),
    ] {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
        let bootstrap = scene.bootstrap(proof, 0);
        scene
            .seal(&bootstrap)
            .expect("clean seal pins the baseline");
        assert_eq!(scene.adapter.last_fault, Some(7));
        if pin == 9 {
            // Advance the pin past the bracket under test: a clean
            // 9/9 collection absorbs the post-collection move.
            scene.attest();
            let advance = begin_bytes(1, 2, create, 0);
            scene.ingest(&advance);
            scene.ingest(&end_bytes(&advance, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
            scene
                .seal_at(&bootstrap, 9)
                .expect("clean 9/9 absorbs to pin 9");
            assert_eq!(scene.adapter.last_fault, Some(9));
        }
        scene.attest();
        let next = begin_bytes(1, 3, create, 0);
        scene.ingest(&next);
        scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
        scene.prepare_claims();
        let frontier = scene.adapter.consumed_frontier();
        let mut reaudit = scene.audit();
        reaudit.fault_before = 8;
        reaudit.fault_after = 8;
        reaudit.h0_below = 8;
        reaudit.h3 = H3DispositionEvidence::scripted_clean_pending(3, Some(4));
        let before = scene.adapter.joint_void_diagnosis();
        // The seal-time reread lands after the audited close: only
        // the audited bracket decides forward vs stale.
        let cell = ScriptedFaultCell::steady(9);
        let failure = scene
            .adapter
            .seal(
                &mut scene.model,
                &reaudit,
                &bootstrap,
                frontier,
                &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(
                    &bootstrap,
                )),
                &cell,
            )
            .expect_err("chain plus pending with a later reread must refuse");
        assert_eq!(failure.gap, gap, "pin {pin} with seal reread 9");
        assert_eq!(failure.h3_voided, None, "neither arm acknowledges H3");
        assert_eq!(
            scene.adapter.last_fault,
            Some(carried),
            "pin {pin} carries its own close"
        );
        let after = scene.adapter.joint_void_diagnosis();
        if pin == 7 {
            assert_eq!(failure.fence, None, "forward pending fences nothing");
            assert_eq!(after.void_audit, before.void_audit, "pending voids nothing");
            assert_eq!(
                after.audit_fault_absorbed_chain, before.audit_fault_absorbed_chain,
                "the carry absorbs nothing"
            );
            assert_eq!(
                after.audit_fault_absorbed_reread, before.audit_fault_absorbed_reread,
                "the carry absorbs nothing"
            );
        } else {
            assert!(
                failure.fence.is_some(),
                "the stale bracket keeps its void fence"
            );
            assert_eq!(
                after.void_audit,
                before.void_audit + 1,
                "the stale bracket voids once"
            );
            assert_eq!(
                after.audit_fault_changed_chain,
                before.audit_fault_changed_chain + 1,
                "the stale bracket counts its chain site"
            );
            assert_eq!(
                after.audit_fault_absorbed_chain, before.audit_fault_absorbed_chain,
                "the stale void absorbs nothing"
            );
            assert_eq!(
                after.audit_fault_absorbed_reread, before.audit_fault_absorbed_reread,
                "the stale void absorbs nothing"
            );
        }
    }
}

#[test]
fn void_wiped_wrong_descriptor_end_taints() {
    // Mismatched late END after a global void wipe: the release
    // excuses the missing BEGIN (loss of model continuity), never a
    // contradicting function. A separately valid END for another
    // descriptor is independent mismatch evidence and must taint
    // with EndBeginMismatch, like the retained-BEGIN path does.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let sign = function_id("C_Sign");
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, sign, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    scene.adapter.void_staged();
    let foreign = begin_bytes(1, 1, create, 0);
    let end = end_bytes(&foreign, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::EndBeginMismatch),
        "a wrong-descriptor END after a wipe must contradict, not dispose"
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "the function mismatch must taint the image"
    );
    let diagnosis = scene.adapter.contradiction_diagnosis();
    assert_eq!(
        diagnosis.end_begin_mismatch, 1,
        "the mismatch counts its own telemetry"
    );
    assert_eq!(
        diagnosis.terminal_before_begin, 0,
        "no TerminalBeforeBegin excuse for a mismatching END"
    );
}

#[test]
fn scoped_wipe_wrong_descriptor_end_taints() {
    // Scoped twin of the global wrong-descriptor twin above: a
    // watchdog-scoped wipe releases the BEGIN the same way, so a
    // wrong-descriptor late END must still taint.
    use super::joint_driver::JointVoidScope;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut harness = OwnerHarness::new(image_default());
    let sign = function_id("C_Sign");
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, sign, 0);
    let proof = harness.attest();
    harness.ingest(&begin);
    harness.owner.adapter_mut().stream_broken = false;
    let key = proof.key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    assert_eq!(harness.owner.void_ingest_break(), Ok(true));
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped)
    );
    let foreign = begin_bytes(1, 1, create, 0);
    let end = end_bytes(&foreign, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(
        harness.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::EndBeginMismatch),
        "a wrong-descriptor END after a scoped wipe must contradict"
    );
    assert!(
        harness.owner.adapter().image_refused((COOKIE, EXEC)),
        "the scoped mismatch must taint the image"
    );
}

#[test]
fn audit_void_gaps_cover_every_void_arm_gap_in_order() {
    // The drain's gap order is load-bearing: it drives disclosure
    // and parallels the coordinator baseline. It must name exactly
    // the seven reject_audit void gaps, in brief order.
    assert_eq!(
        AUDIT_VOID_GAPS,
        [
            JournalGap::FaultChanged,
            JournalGap::H3Loss,
            JournalGap::Discarded,
            JournalGap::Malformed,
            JournalGap::CounterUnprovable,
            JournalGap::FaultUnreadable,
            JournalGap::ResourceUnavailable,
        ]
    );
}

#[test]
fn object_journal_clean_seal_counts_no_audit_void() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Healthy twin: a seal that passes on a clean audit voids nothing
    // and counts no audit void. Setup mirrors the healthy creation in
    // object_journal_start_terminal_matrix.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("healthy seal passes");
    assert_eq!(success.prefix.settled().len(), 1);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        (after.void_audit, after.break_dispose, after.break_ingest),
        (0, 0, 0),
        "a clean seal counts no voids of any kind"
    );
}

#[test]
fn object_journal_void_diagnosis_counts_per_key_states() {
    // Per-key gauges: a fresh adapter counts zero keys in every state;
    // after one key is attested, refused and image-tainted (never
    // sealed), it counts one total, one refused, one tainted and one
    // pending (no pinned bootstrap).
    let mut scene = Scene::new(image_default());
    let empty = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        (
            empty.keys_total,
            empty.keys_refused,
            empty.keys_tainted,
            empty.keys_pending
        ),
        (0, 0, 0, 0),
        "a fresh adapter holds no keys"
    );
    let image = (scene.fixture.image.task_cookie, scene.fixture.image.exec_id);
    let _ = scene.attest();
    let populated = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        (
            populated.keys_total,
            populated.keys_refused,
            populated.keys_tainted,
            populated.keys_pending
        ),
        (1, 0, 0, 1),
        "an attested-but-unsealed key pends"
    );
    let _ = scene.adapter.refuse_disposed_raw(
        &mut scene.model,
        std::iter::empty(),
        true,
        JournalGap::Malformed,
    );
    scene
        .adapter
        .taint_image(image, TaintCause::SightingFailure);
    let marked = scene.adapter.joint_void_diagnosis();
    assert_eq!(marked.keys_total, 1, "refusal and taint keep the key");
    assert_eq!(marked.keys_refused, 1, "the refused key counts");
    assert_eq!(
        marked.keys_tainted, 1,
        "a key of a tainted image counts as tainted"
    );
    assert_eq!(marked.keys_pending, 1, "an unsealed key still pends");
}

#[test]
fn object_journal_void_carry_adopts_all_counters() {
    // Retirement carry: adopting a counter snapshot moves all event
    // counters (Task 0 five plus the scope-round audit split, the
    // absorb split and the feed-ended count); the per-key gauges
    // recompute from this owner's own (empty) retained state instead
    // of being carried.
    let mut scene = Scene::new(image_default());
    let carried = JointVoidCounts {
        break_dispose: 3,
        break_ingest: 5,
        void_audit: 7,
        void_resync: 11,
        seal_below_fence: 13,
        audit_fault_changed_chain: 17,
        audit_fault_changed_reread: 19,
        audit_h3_loss: 23,
        audit_discarded: 29,
        audit_malformed: 31,
        audit_counter_unprovable: 37,
        audit_fault_unreadable: 41,
        audit_resource_unavailable: 43,
        audit_fault_absorbed_chain: 53,
        audit_fault_absorbed_reread: 59,
        voids_ended_joint_feed: 47,
    };
    scene.adapter.carry_joint_void_counts(&carried);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        (
            after.break_dispose,
            after.break_ingest,
            after.void_audit,
            after.void_resync,
            after.seal_below_fence
        ),
        (3, 5, 7, 11, 13),
        "the carry adopts every Task 0 event counter"
    );
    assert_eq!(
        (
            after.audit_fault_changed_chain,
            after.audit_fault_changed_reread,
            after.audit_h3_loss,
            after.audit_discarded,
            after.audit_malformed,
            after.audit_counter_unprovable,
            after.audit_fault_unreadable,
            after.audit_resource_unavailable,
            after.audit_fault_absorbed_chain,
            after.audit_fault_absorbed_reread,
            after.voids_ended_joint_feed,
        ),
        (17, 19, 23, 29, 31, 37, 41, 43, 53, 59, 47),
        "the carry adopts every scope-round event counter"
    );
    assert_eq!(
        (
            after.keys_total,
            after.keys_refused,
            after.keys_tainted,
            after.keys_pending
        ),
        (0, 0, 0, 0),
        "gauges recompute from the new owner's empty state"
    );
}

#[test]
fn object_journal_linked_resync_fence_admits_only_post_fence_births() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // A linked lane re-syncs after an unlocalized raw disposal only
    // above a fence on the consumed history. Pre-loss keys stay
    // refused; a new key's birth at the fence attests and seals,
    // and a birth strictly below the fence refuses.
    let mut scene = Scene::new(image_default());
    let y_proof = scene.attest();
    let create = function_id("C_CreateObject");
    let y_begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&y_begin);
    scene.ingest(&end_bytes(&y_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let lost_through = scene.adapter.consumed_through;
    assert!(lost_through >= 2, "the pre-loss history was consumed");
    let failure = scene.adapter.refuse_disposed_raw(
        &mut scene.model,
        std::iter::empty(),
        true,
        JournalGap::Malformed,
    );
    assert_eq!(failure.gap, JournalGap::Malformed);
    assert!(scene.adapter.invalidated);
    assert!(scene.adapter.proof_refused_for_test(y_proof));

    // The real re-sync on the linked producers fences exactly the
    // consumed history.
    let producers = scene.producers();
    assert!(producers.journal_linked());
    assert!(scene.adapter.bind_resource_producers(&producers));
    let cut = crate::events::EventDrain::over_domain(
        crate::events::ScriptedRecords::records(Vec::<Vec<u8>>::new(), 1),
        scene.retained_events.clone(),
    )
    .consumption_cut()
    .expect("an idle drain names its cut");
    let resolved = scene.adapter.resolve_birth_cut(&cut, &producers);
    assert!(
        resolved.is_ok(),
        "the linked lane re-syncs: {:?}",
        resolved.err()
    );
    assert!(!(scene.adapter.invalidated || scene.adapter.stream_broken));
    assert_eq!(
        *scene.adapter.voided_through, lost_through,
        "the fence is exactly the consumed history"
    );

    // A new key's history above the fence.
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let x_begin = begin_bytes_image(2, 1, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest(&x_begin);
    let x_end = end_bytes(&x_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60);
    assert_eq!(scene.ingest(&x_end), JournalDisposition::EndStaged);
    let mut x_fixture = AttestationFixture::new(x_image);
    let x_proof = scene.admit_other_end(&mut x_fixture, "C_CreateObject", &x_end);
    assert!(!scene.adapter.proof_refused_for_test(x_proof));
    // Strictly below the fence refuses.
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                x_proof,
                BirthKind::ExecMarker,
                lost_through - 1,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::BelowVoidFence)
    );
    // Exactly at the fence, an exec birth (first seen above the
    // cut) attests and seals the new history.
    let resume = BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(
            x_proof,
            BirthKind::ExecMarker,
            lost_through,
            scene.closure_generation(),
        ),
    )
    .expect("a post-fence birth attests");
    let success = scene.seal(&resume).expect("a post-fence birth seals");
    assert_eq!(success.prefix.settled().len(), 1);

    // The pre-loss key stays refused at the seal.
    let y_bootstrap = BootstrapReceipt::scripted(
        y_proof,
        BirthKind::AbsenceAppearance,
        lost_through,
        scene.closure_generation(),
    );
    let refused = scene
        .seal(&y_bootstrap)
        .expect_err("a pre-loss key never seals after the re-sync");
    assert_eq!(refused.gap, JournalGap::DomainTainted);
}

/// F16 residual (review item 5): the userspace journal re-checks
/// every kind-7 wire cell with the same classifiers. Forged VALUE
/// cells with an out-of-range (13) or zero code recheck to
/// Unsupported with no retained value; the healthy code
/// establishes; an unknown kind stays excluded however its
/// status reads.
#[test]
fn object_journal_parameter_set_forged_cells_recheck_unsupported() {
    let unsupported = AttrObservation::classified(
        Some(SafeAttributeKind::ParameterSet),
        QueryStatus::Unsupported,
        None,
    );
    assert_eq!(
        attribute_cell(7, 1, 13),
        unsupported,
        "a forged (7,1,13) cell rechecks unsupported"
    );
    assert_eq!(
        attribute_cell(7, 1, 0),
        unsupported,
        "a forged (7,1,0) cell rechecks unsupported"
    );
    assert_eq!(
        attribute_cell(7, 1, 2),
        AttrObservation::classified(
            Some(SafeAttributeKind::ParameterSet),
            QueryStatus::Established,
            Some(FieldValue::Scalar(2)),
        ),
        "the healthy (7,1,2) cell establishes"
    );
    assert_eq!(
        attribute_cell(8, 1, 2).status(),
        QueryStatus::Excluded,
        "an unknown kind retains nothing"
    );
}

/// R2 new-site: the wire→journal curve mapping is exact on all
/// seven codes — the three secp codes plus the four
/// Montgomery/Edwards codes. Swapping two codes must fail here,
/// not surface as a mislabeled curve downstream.
#[test]
fn object_journal_curve_codes_map_to_exact_curves() {
    use p11scope_ebpf_common::object_policy::SafeCurve;
    for (code, curve, name) in [
        (1u16, SafeCurve::Secp256r1, "secp256r1"),
        (2u16, SafeCurve::Secp384r1, "secp384r1"),
        (3u16, SafeCurve::Secp521r1, "secp521r1"),
        (4u16, SafeCurve::X25519, "x25519"),
        (5u16, SafeCurve::X448, "x448"),
        (6u16, SafeCurve::Ed25519, "ed25519"),
        (7u16, SafeCurve::Ed448, "ed448"),
    ] {
        assert_eq!(
            attribute_cell(6, 1, code),
            AttrObservation::classified(
                Some(SafeAttributeKind::EcParams),
                QueryStatus::Established,
                Some(FieldValue::Curve(curve)),
            ),
            "wire curve code {code} decodes to {name}"
        );
    }
    assert_eq!(
        attribute_cell(6, 1, 8).status(),
        QueryStatus::Unsupported,
        "an out-of-range curve code retains nothing"
    );
}

/// Controller KEYMETA-T1 rulings 2026-11-16, ruling 2: the
/// journal carries the wire TRUNCATED bit beside the retained
/// first eight cells, so promotion records a template beyond
/// eight slots. Without the bit the list decodes untruncated.
#[test]
fn object_journal_attribute_list_carries_wire_truncated_bit() {
    fn list(flags: u8) -> [u8; 36] {
        let mut list = [0u8; 36];
        for index in 0..8 {
            list[4 * index] = 1;
            list[4 * index + 1] = 1;
            list[4 * index + 2] = 4;
        }
        list[32] = 8;
        list[33] = flags;
        list
    }
    let complete = attribute_list(&list(0x01)).expect("inspected list decodes");
    assert!(
        !complete.truncated(),
        "no truncation bit, no truncation recorded"
    );
    let truncated = attribute_list(&list(0x03)).expect("inspected list decodes");
    assert!(
        truncated.truncated(),
        "the wire TRUNCATED bit is carried to promotion"
    );
}

/// Fix round 4 (t3 M3): the journal carries the wire
/// HEADER_READ_FAILURE and INVALID_SPAN bits beside the retained
/// cells, so promotion names partly-read templates. Without
/// either bit the list decodes fully read.
#[test]
fn object_journal_attribute_list_carries_wire_partly_read_bits() {
    fn list(flags: u8) -> [u8; 36] {
        let mut list = [0u8; 36];
        for index in 0..8 {
            list[4 * index] = 1;
            list[4 * index + 1] = 1;
            list[4 * index + 2] = 4;
        }
        list[32] = 8;
        list[33] = flags;
        list
    }
    let clean = attribute_list(&list(0x01)).expect("inspected list decodes");
    assert!(!clean.partly_read(), "no failure bit, fully read");
    let header = attribute_list(&list(0x05)).expect("inspected list decodes");
    assert!(
        header.partly_read(),
        "HEADER_READ_FAILURE is carried to promotion"
    );
    let mut span = [0u8; 36];
    span[33] = 0x08;
    let refused = attribute_list(&span).expect("a refused span still decodes");
    assert!(
        refused.partly_read(),
        "INVALID_SPAN is carried to promotion"
    );
    assert!(!refused.truncated(), "a refused span is not a truncation");
}

#[test]
fn object_journal_fork_child_birth_after_parent_h3_void_respects_fence() {
    use crate::semantics_objects::{Birth, FieldState, KeyLabel, Lifetime, ViewOrigin};
    use p11scope_ebpf_common::event_type;
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_ACCESS, OBJECT_ACTION_CREATE};

    // The parent seals a create plus an RSA-2048 label read, then the
    // lane voids on H3 loss. Child C is forked before the void, child
    // A at the void ordinal, child B after it (all fork-without-exec:
    // fresh cookie, parent exec id). No child birth may name a cut
    // below the void, and no child publish may carry the voided
    // parent label: inherited session and object words join as
    // first-observed unknowns in the child's own domain.
    const INHERITED_KEY: u64 = 0x9090_9090_9090_9090;
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let getattr = function_id("C_GetAttributeValue");
    let sign_init = function_id("C_SignInit");
    let init_capture = capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL;
    let query_capture = capture::MECHANISM_NONE | capture::OUTPUT_NULL;

    // Ordinals 1-2: the parent creates the object the children inherit.
    let p_begin = begin_bytes(1, 1, create, 0);
    let p_end = end_bytes(&p_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    scene.ingest(&p_begin);
    scene.ingest(&p_end);
    // Ordinal 3: fork record sighting pre-void child C.
    let child_c = ImageIdentity {
        task_cookie: COOKIE + 7,
        exec_id: EXEC,
    };
    let mut fork_c = ordinary_for(&p_begin, 0);
    fork_c.event_type = event_type::FORK;
    fork_c.child_image = child_c;
    assert_eq!(
        scene.ingest_ordinary(fork_c),
        JournalDisposition::OrdinaryCounted
    );
    // Ordinals 4-5: the parent establishes RSA-2048 on the object.
    let p_get = begin_bytes_shaped(
        1,
        2,
        getattr,
        0,
        (COOKIE, EXEC),
        SESSION,
        0,
        query_capture,
        Some((INHERITED_KEY, 1)),
        None,
        FLAGS,
    );
    let p_get_end = end_bytes_getattr(
        &p_get,
        0,
        ENTRY_NS + 55,
        &[(1, 1, 3), (2, 1, 0), (5, 1, 2048)],
    );
    scene.ingest(&p_get);
    assert_eq!(scene.ingest(&p_get_end), JournalDisposition::EndStaged);
    // Admit and seal the parent history before the void.
    let JournalRecord::End(create_return) =
        decode_journal_record(&p_end, &scene.descriptors).unwrap()
    else {
        panic!("END")
    };
    let admitted_create = scene
        .fixture
        .admit_original_event("C_CreateObject", create_return.payload_base().event);
    let parent_proof = scene.adapter.attest_key(&admitted_create).unwrap();
    let JournalRecord::End(get_return) =
        decode_journal_record(&p_get_end, &scene.descriptors).unwrap()
    else {
        panic!("END")
    };
    let admitted_get = scene
        .fixture
        .admit_original_event("C_GetAttributeValue", get_return.payload_base().event);
    scene.adapter.attest_key(&admitted_get).unwrap();
    let parent_seal = scene
        .seal(&scene.bootstrap(parent_proof, 0))
        .expect("parent seals before the void");
    assert_eq!(parent_seal.prefix.settled().len(), 2);
    let parent_view = parent_seal
        .effects
        .effects
        .iter()
        .find_map(|effect| match effect {
            ObjectEffect::Created { object, .. } => Some(*object),
            _ => None,
        })
        .expect("parent create effect");
    {
        let projection = scene.model.project();
        let view = projection.object(parent_view).expect("parent view");
        assert_eq!(view.label, Some(KeyLabel::Rsa { modulus_bits: 2048 }));
        assert_eq!(view.lifetime, Lifetime::Live);
    }
    // Ordinal 6: fork record sighting child A at the void ordinal.
    let child_a = ImageIdentity {
        task_cookie: COOKIE + 9,
        exec_id: EXEC,
    };
    let mut fork_a = ordinary_for(&p_begin, 0);
    fork_a.event_type = event_type::FORK;
    fork_a.child_image = child_a;
    assert_eq!(
        scene.ingest_ordinary(fork_a),
        JournalDisposition::OrdinaryCounted
    );
    assert_eq!(scene.adapter.consumed_through, 6);
    // H3 loss voids at 6 with the parent key present.
    let void_bootstrap = scene.bootstrap(parent_proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    let failure = scene
        .seal_explicit(
            &loss,
            &void_bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&void_bootstrap),
        )
        .expect_err("H3 loss voids");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    assert_eq!(failure.h3_voided, Some(6));
    // The voided parent label stays in the model, retired: the
    // children's unknowns below prove non-inheritance, not absence.
    {
        let projection = scene.model.project();
        let view = projection.object(parent_view).expect("voided parent view");
        assert_eq!(view.lifetime, Lifetime::Retired(ObjectGap::OutcomeLost));
        assert_eq!(view.label, Some(KeyLabel::Rsa { modulus_bits: 2048 }));
    }
    // Ordinal 7: fork record sighting post-void child B.
    let child_b = ImageIdentity {
        task_cookie: COOKIE + 11,
        exec_id: EXEC,
    };
    let mut fork_b = ordinary_for(&p_begin, 0);
    fork_b.event_type = event_type::FORK;
    fork_b.child_image = child_b;
    assert_eq!(
        scene.ingest_ordinary(fork_b),
        JournalDisposition::OrdinaryCounted
    );
    // Each child signs once with the inherited session and key words.
    let sign_call = |thread: u64, image: ImageIdentity, ts: u64| {
        let begin = begin_bytes_shaped(
            thread,
            1,
            sign_init,
            0,
            (image.task_cookie, image.exec_id),
            SESSION,
            1,
            init_capture,
            Some((INHERITED_KEY, 1)),
            None,
            FLAGS,
        );
        let end = end_bytes(&begin, OBJECT_ACTION_ACCESS, 0, ts);
        (begin, end)
    };
    let (a_begin, a_end) = sign_call(2, child_a, ENTRY_NS + 60);
    scene.ingest(&a_begin);
    assert_eq!(scene.ingest(&a_end), JournalDisposition::EndStaged);
    let (b_begin, b_end) = sign_call(3, child_b, ENTRY_NS + 70);
    scene.ingest(&b_begin);
    assert_eq!(scene.ingest(&b_end), JournalDisposition::EndStaged);
    let (c_begin, c_end) = sign_call(4, child_c, ENTRY_NS + 80);
    scene.ingest(&c_begin);
    assert_eq!(scene.ingest(&c_end), JournalDisposition::EndStaged);
    // All three child keys bind only after the void.
    let mut fa = AttestationFixture::new(child_a);
    let a_proof = scene.admit_other_end(&mut fa, "C_SignInit", &a_end);
    let mut fb = AttestationFixture::new(child_b);
    let b_proof = scene.admit_other_end(&mut fb, "C_SignInit", &b_end);
    let mut fc = AttestationFixture::new(child_c);
    let c_proof = scene.admit_other_end(&mut fc, "C_SignInit", &c_end);
    let attest = |scene: &Scene, proof: JournalDomainProof, birth: BirthKind, cut: u64| {
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(proof, birth, cut, scene.closure_generation()),
        )
    };
    // Below the fence every child birth refuses, both kinds, at the
    // cut and at the boundary just under it.
    for (proof, who) in [(a_proof, "A"), (b_proof, "B"), (c_proof, "C")] {
        for birth in [BirthKind::ExecMarker, BirthKind::AbsenceAppearance] {
            assert_eq!(
                attest(&scene, proof, birth, 0),
                Err(BirthRefusal::BelowVoidFence),
                "{who} cut 0 {birth:?}"
            );
            assert_eq!(
                attest(&scene, proof, birth, 5),
                Err(BirthRefusal::BelowVoidFence),
                "{who} cut 5 {birth:?}"
            );
        }
    }
    // At the fence the kind rules still apply on top of it.
    assert_eq!(
        attest(&scene, a_proof, BirthKind::ExecMarker, 6),
        Err(BirthRefusal::NoveltyBroken),
        "A sighted at its cut"
    );
    assert_eq!(
        attest(&scene, b_proof, BirthKind::AbsenceAppearance, 6),
        Err(BirthRefusal::AbsenceUnproven),
        "B unseen at its cut"
    );
    assert_eq!(
        attest(&scene, b_proof, BirthKind::AbsenceAppearance, 7),
        Err(BirthRefusal::AbsenceUnproven),
        "B fork inheritance is affecting"
    );
    assert_eq!(
        attest(&scene, c_proof, BirthKind::ExecMarker, 6),
        Err(BirthRefusal::NoveltyBroken),
        "C fenced past is still a past"
    );
    // Scripted receipts bypassing attestation still refuse at seal.
    let audit = scene.audit();
    let frontier = scene.adapter.consumed_frontier();
    for (proof, birth, who) in [
        (a_proof, BirthKind::ExecMarker, "A exec"),
        (b_proof, BirthKind::ExecMarker, "B exec"),
        (a_proof, BirthKind::AbsenceAppearance, "A absence"),
        (b_proof, BirthKind::AbsenceAppearance, "B absence"),
    ] {
        let scripted = BootstrapReceipt::scripted(proof, birth, 0, scene.closure_generation());
        let refused = scene
            .seal_explicit(
                &audit,
                &scripted,
                frontier,
                SessionBirthEvidence::scripted_for_receipt(&scripted),
            )
            .expect_err("seal below the fence refuses");
        assert_eq!(refused.gap, JournalGap::BootstrapMismatch, "{who}");
    }
    // C's absence cut 5 passes birth verification (a pre-void fork is
    // fenced history) but the seal refuses it below the fence.
    let scripted = BootstrapReceipt::scripted(
        c_proof,
        BirthKind::AbsenceAppearance,
        5,
        scene.closure_generation(),
    );
    let refused = scene
        .seal_explicit(
            &audit,
            &scripted,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&scripted),
        )
        .expect_err("seal below the fence refuses");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
    // Sound resumptions at the fence attest and seal one settled call
    // each, strictly above the void.
    let a_receipt = attest(&scene, a_proof, BirthKind::AbsenceAppearance, 6)
        .expect("A absence at the fence attests");
    let b_receipt =
        attest(&scene, b_proof, BirthKind::ExecMarker, 6).expect("B exec at the fence attests");
    let c_receipt = attest(&scene, c_proof, BirthKind::AbsenceAppearance, 6)
        .expect("C absence at the fence attests");
    let a_seal = scene.seal(&a_receipt).expect("A seals");
    let b_seal = scene.seal(&b_receipt).expect("B seals");
    let c_seal = scene.seal(&c_receipt).expect("C seals");
    for (seal, begin_cut, who) in [(&a_seal, 8, "A"), (&b_seal, 10, "B"), (&c_seal, 12, "C")] {
        assert_eq!(seal.prefix.settled().len(), 1, "{who}");
        assert_eq!(seal.prefix.settled()[0].begin_cut, begin_cut, "{who}");
        assert_eq!(seal.prefix.settled()[0].function, sign_init, "{who}");
        assert_eq!(seal.prefix.birth_cut(), 6, "{who}");
        assert_eq!(seal.prefix.bootstrap_cut(), Some(7), "{who}");
    }
    // Each child joins the inherited words as a fresh session and a
    // fresh view: the published key use carries no inherited label.
    let mut child_views = Vec::new();
    for (seal, who) in [(&a_seal, "A"), (&b_seal, "B"), (&c_seal, "C")] {
        assert!(
            seal.effects
                .effects
                .iter()
                .any(|effect| matches!(effect, ObjectEffect::SessionFirstObserved { .. })),
            "{who} fresh session"
        );
        let first = seal
            .effects
            .effects
            .iter()
            .find_map(|effect| match effect {
                ObjectEffect::FirstObserved { object, .. } => Some(*object),
                _ => None,
            })
            .expect("fresh child view");
        assert_ne!(first, parent_view, "{who} view is not the parent view");
        let joined = seal
            .effects
            .effects
            .iter()
            .find_map(|effect| match effect {
                ObjectEffect::Referenced {
                    object,
                    key_use,
                    label,
                    metadata,
                    ..
                } if *object == first => Some((*key_use, *label, *metadata)),
                _ => None,
            })
            .expect("child key use");
        assert!(joined.0, "{who} key use");
        assert_eq!(joined.1, None, "{who} no inherited label");
        assert_eq!(
            joined.2.established_count(),
            0,
            "{who} no inherited metadata"
        );
        assert_eq!(joined.2.requested_count(), 0, "{who} nothing requested");
        child_views.push((first, who));
    }
    assert_ne!(child_views[0].0, child_views[1].0);
    assert_ne!(child_views[0].0, child_views[2].0);
    assert_ne!(child_views[1].0, child_views[2].0);
    {
        let projection = scene.model.project();
        for (id, who) in &child_views {
            let view = projection.object(*id).expect("child view");
            assert_eq!(view.origin, ViewOrigin::FirstObserved, "{who}");
            assert_eq!(view.birth, Birth::Unknown, "{who}");
            assert_eq!(view.label, None, "{who}");
            for kind in [
                SafeAttributeKind::Class,
                SafeAttributeKind::KeyType,
                SafeAttributeKind::Token,
                SafeAttributeKind::ValueLen,
                SafeAttributeKind::ModulusBits,
                SafeAttributeKind::EcParams,
                // F16 residual (review item 9): the seventh
                // field joins the no-inheritance pin.
                SafeAttributeKind::ParameterSet,
            ] {
                assert_eq!(
                    view.established.field(kind),
                    FieldState::Unknown,
                    "{who} {kind:?}"
                );
            }
        }
    }
}

#[test]
fn object_journal_fork_exec_child_birth_after_parent_h3_void_respects_fence() {
    use p11scope_ebpf_common::event_type;
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_ACCESS, OBJECT_ACTION_CREATE};

    // Fork plus exec: the fork record names the pre-exec image while
    // the child's calls arrive under the post-exec image, which has
    // no fork sighting of its own. Below-fence births refuse; exec
    // birth at the fence resumes without the voided parent history.
    // The post-exec image uses a distinct cookie: the attestation
    // fixture's legacy observation hard-codes exec 0, and every
    // journal/model key uses the exact (cookie, exec) pair, so a
    // distinct pair exercises the identical paths.
    const INHERITED_KEY: u64 = 0x9090_9090_9090_9090;
    let mut scene = Scene::new(image_default());
    let y_proof = scene.attest();
    let create = function_id("C_CreateObject");
    let sign_init = function_id("C_SignInit");
    let p_begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&p_begin);
    scene.ingest(&end_bytes(&p_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    // Ordinal 3: fork record naming the pre-exec child image.
    let pre_exec = ImageIdentity {
        task_cookie: COOKIE + 13,
        exec_id: EXEC,
    };
    let post_exec = ImageIdentity {
        task_cookie: COOKIE + 14,
        exec_id: EXEC,
    };
    let mut fork = ordinary_for(&p_begin, 0);
    fork.event_type = event_type::FORK;
    fork.child_image = pre_exec;
    assert_eq!(
        scene.ingest_ordinary(fork),
        JournalDisposition::OrdinaryCounted
    );
    assert_eq!(scene.adapter.consumed_through, 3);
    let y_bootstrap = scene.bootstrap(y_proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    let failure = scene
        .seal_explicit(
            &loss,
            &y_bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&y_bootstrap),
        )
        .expect_err("H3 loss voids");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    // Ordinals 4-5: the post-exec child signs with inherited words.
    let begin = begin_bytes_shaped(
        2,
        1,
        sign_init,
        0,
        (post_exec.task_cookie, post_exec.exec_id),
        SESSION,
        1,
        capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
        Some((INHERITED_KEY, 1)),
        None,
        FLAGS,
    );
    let end = end_bytes(&begin, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 60);
    scene.ingest(&begin);
    assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    let mut fixture = AttestationFixture::new(post_exec);
    let proof = scene.admit_other_end(&mut fixture, "C_SignInit", &end);
    let attest = |scene: &Scene, birth: BirthKind, cut: u64| {
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(proof, birth, cut, scene.closure_generation()),
        )
    };
    assert_eq!(
        attest(&scene, BirthKind::ExecMarker, 0),
        Err(BirthRefusal::BelowVoidFence)
    );
    assert_eq!(
        attest(&scene, BirthKind::AbsenceAppearance, 0),
        Err(BirthRefusal::BelowVoidFence)
    );
    assert_eq!(
        attest(&scene, BirthKind::AbsenceAppearance, 3),
        Err(BirthRefusal::AbsenceUnproven),
        "post-exec image unseen at the fence"
    );
    // A scripted receipt bypassing attestation still refuses at seal.
    let scripted =
        BootstrapReceipt::scripted(proof, BirthKind::ExecMarker, 0, scene.closure_generation());
    let audit = scene.audit();
    let frontier = scene.adapter.consumed_frontier();
    let refused = scene
        .seal_explicit(
            &audit,
            &scripted,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&scripted),
        )
        .expect_err("seal below the fence refuses");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
    // Exec birth at the fence resumes and seals without inheritance.
    let receipt = attest(&scene, BirthKind::ExecMarker, 3).expect("exec at the fence attests");
    let success = scene.seal(&receipt).expect("exec at the fence seals");
    assert_eq!(success.prefix.settled().len(), 1);
    assert_eq!(success.prefix.settled()[0].begin_cut, 4);
    assert_eq!(success.prefix.birth_cut(), 3);
    assert!(
        success
            .effects
            .effects
            .iter()
            .any(|effect| matches!(effect, ObjectEffect::FirstObserved { .. }))
    );
    let joined = success
        .effects
        .effects
        .iter()
        .find_map(|effect| match effect {
            ObjectEffect::Referenced {
                label, metadata, ..
            } => Some((*label, *metadata)),
            _ => None,
        })
        .expect("child key use");
    assert_eq!(joined.0, None);
    assert_eq!(joined.1.established_count(), 0);
}

#[test]
fn object_journal_bootstrap_requires_birth_and_closure() {
    use p11scope_ebpf_common::object_journal::JOURNAL_BEGIN_NO_END;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // G10 gate: genuine image-bound post-attachment birth plus the
    // closed endpoint set permits bootstrap through production
    // attestation; pre-attachment birth, a foreign domain, an
    // unsupported affecting endpoint and a stale closure refuse.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let birth = BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(proof, BirthKind::ExecMarker, 0, scene.closure_generation()),
    )
    .expect("genuine birth attests");
    let success = scene.seal(&birth).expect("genuine birth seals");
    assert_eq!(success.prefix.settled().len(), 1);
    assert_eq!(success.prefix.birth_cut(), 0);

    // Pre-attachment birth: an END with no BEGIN proves pre-attach
    // provider history and taints the image before any key binds.
    let mut scene = Scene::new(image_default());
    scene.attest();
    let ghost = begin_bytes(1, 1, create, 0);
    let orphan = end_bytes(&ghost, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&orphan),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    let readmitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&readmitted),
        Err(AttestationRefusal::ImageTainted)
    );

    // Foreign domain: a proof minted on another adapter names no key
    // here, so the seal cannot bind it.
    let mut scene = Scene::new(image_default());
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let mut foreign = Scene::new(image_default());
    let foreign_proof = foreign.attest();
    let receipt = BootstrapReceipt::scripted(
        foreign_proof,
        BirthKind::ExecMarker,
        0,
        scene.closure_generation(),
    );
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &audit,
            &receipt,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&receipt),
        )
        .expect_err("foreign proof never binds");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);

    // Unsupported affecting endpoint: its invocation taints, and
    // birth attestation refuses the image. KEM used to be the
    // control here; it is modeled now, so the still-negative
    // authenticated wrap carries the control.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let auth_wrap = function_id("C_WrapKeyAuthenticated");
    assert_eq!(
        scene.ingest(&begin_bytes(1, 1, auth_wrap, JOURNAL_BEGIN_NO_END)),
        JournalDisposition::NegativeOnlyInvalidated
    );
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                proof,
                BirthKind::ExecMarker,
                0,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::ImageTainted)
    );

    // Stale closure: advancing the generation retires the receipt.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let birth = BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(proof, BirthKind::ExecMarker, 0, scene.closure_generation()),
    )
    .expect("birth attests");
    let aux = AttestationFixture::new(image_default());
    assert!(
        scene
            .adapter
            .install_closure_grant(&SessionClosureGrant::observe(aux.attachment()))
    );
    let frontier = scene.adapter.consumed_frontier();
    let audit = JournalAuditReceipt::scripted(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        1,
    );
    let refused = scene
        .seal_explicit(
            &audit,
            &birth,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&birth),
        )
        .expect_err("stale closure refuses");
    assert_eq!(refused.gap, JournalGap::ClosureStale);
}

#[test]
fn object_journal_policy_capacity_bounds() {
    // At policy scale: 16,448 thread floors fill across sealing
    // batches and the 16,449th taints its image (floors never
    // recycle); then 4,096 opens fill the table on one live thread
    // and the 4,097th is refused for capacity, never dropped.
    let mut scene = Scene::new(image_default());
    // H3 admits each call before its batch seals; conversions
    // consume as they go (one in-flight admission stays ahead).
    let proof = scene.attest_function("C_Sign");
    let sign = function_id("C_Sign");
    let bootstrap = scene.bootstrap(proof, 0);
    for thread in 1..=16_448u64 {
        scene.attest_function("C_Sign");
        let begin = begin_bytes(thread, 1, sign, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes_absent(&begin, 0, ENTRY_NS + 50));
        if thread % 512 == 0 || thread == 16_448 {
            scene.seal(&bootstrap).expect("batch seal passes");
        }
    }
    assert_eq!(scene.adapter.floors.len(), 16_448);
    assert_eq!(scene.adapter.sightings.len(), 1);
    assert!(scene.adapter.open.is_empty());
    // The 16,449th thread arrives on another image so the exhaustion
    // taint does not touch the scene image under test.
    let overflow = begin_bytes_image(16_449, 1, sign, 0, (COOKIE + 21, EXEC));
    assert_eq!(
        scene.ingest(&overflow),
        JournalDisposition::Contradiction(JournalContradiction::FloorExhausted)
    );
    // New threads refuse now, but the live thread still admits up to
    // the open bound.
    let create = function_id("C_CreateObject");
    for sequence in 2..=4_097u64 {
        let begin = begin_bytes(1, sequence, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    }
    assert_eq!(scene.adapter.open.len(), 4_096);
    assert_eq!(
        scene.ingest(&begin_bytes(1, 4_098, create, 0)),
        JournalDisposition::BeginRefusedCapacity
    );
    assert_eq!(scene.adapter.refused.len(), 1);
    assert_eq!(scene.adapter.floors.len(), 16_448);
}

#[test]
fn object_journal_taint_set_is_bounded() {
    // I5: the taint set is capped at the sighting bound. A hundred
    // untrackable newcomers past a cap of four must not retain a
    // hundred taints; their records refuse and the retention stays
    // flat.
    let create = function_id("C_CreateObject");
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 8,
            thread_floors: 512,
            refused_begins: 8,
            domain_keys: 4,
            image_sightings: 4,
        },
    );
    let first = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&first), JournalDisposition::BeginAdmitted);
    // Three newcomers still fit the sighting table (each on its own
    // thread); the remaining 97 are untrackable and refuse.
    for (i, cookie) in (1000..1100u64).enumerate() {
        let begin = begin_bytes_image(cookie, 1, create, 0, (cookie, EXEC));
        if i < 3 {
            assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        } else {
            assert_eq!(scene.ingest(&begin), JournalDisposition::Refused);
        }
    }
    assert!(
        scene.adapter.tainted_images.len() <= 4,
        "taint set capped, got {}",
        scene.adapter.tainted_images.len()
    );
    // The overflow latches; unrecorded newcomers still count as
    // tainted and refuse, while tracked images keep working.
    assert!(*scene.adapter.taint_overflow);
    assert!(scene.adapter.is_tainted((1050, EXEC)));
    assert!(!scene.adapter.is_tainted((COOKIE, EXEC)));
    assert!(!scene.adapter.is_tainted((1000, EXEC)));
    let again = begin_bytes_image(1050, 2, create, 0, (1050, EXEC));
    assert_eq!(scene.ingest(&again), JournalDisposition::Refused);
    let tracked = begin_bytes_image(1000, 2, create, 0, (1000, EXEC));
    assert_eq!(scene.ingest(&tracked), JournalDisposition::BeginAdmitted);
}

#[test]
fn review_contradiction_during_shed_grace_stays_refused() {
    // JK-19b F1: a shed-taint eligible to lift turns permanent when a
    // contradiction lands before the lift. Shed first (as the
    // finalizer's refuse_other_caller_image path does), then an
    // unmatched END (TerminalBeforeBegin), then the timely-bind lift
    // attempt: attestation must still refuse ImageTainted.
    let mut scene = Scene::new(image_default());
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    assert!(scene.adapter.image_refused((COOKIE, EXEC)));
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a contradiction during shed grace makes the taint permanent"
    );
    assert!(!scene.adapter.shed_taint_lifted((COOKIE, EXEC)));
    let admitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted)
    );
}

#[test]
fn review_contradiction_before_shed_stays_refused() {
    // JK-19b F1 twin, other order: a contradiction-tainted image that
    // later sheds must never lift either. The shed re-taint lands on
    // an already-tainted image, so it must not gain lift eligibility.
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(scene.adapter.image_refused((COOKIE, EXEC)));
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a shed after a contradiction must not gain lift eligibility"
    );
    assert!(!scene.adapter.shed_taint_lifted((COOKIE, EXEC)));
    let admitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted)
    );
}

#[test]
fn review_shed_only_lift_stays_healthy() {
    // JK-19b F1 guard pin: a shed-taint with no contradiction still
    // lifts, and the image attests again. Failing closed the other
    // way would reintroduce the browser-bootstrap refusal.
    let mut scene = Scene::new(image_default());
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    assert!(scene.adapter.image_refused((COOKIE, EXEC)));
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(!scene.adapter.image_refused((COOKIE, EXEC)));
    assert!(scene.adapter.shed_taint_lifted((COOKIE, EXEC)));
    let admitted = scene.fixture.admit();
    scene
        .adapter
        .attest_key(&admitted)
        .expect("lifted image attests");
}

#[test]
fn review_lift_past_cap_stays_refused() {
    // JK-19b F2: past the lifted cap the taint must stay (fail
    // closed), not lift without fallback eligibility.
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 8,
            thread_floors: 8,
            refused_begins: 8,
            domain_keys: 8,
            image_sightings: 1,
        },
    );
    let other = (COOKIE + 11, EXEC);
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(scene.adapter.shed_taint_lifted((COOKIE, EXEC)));
    assert!(scene.adapter.refuse_other_caller_image(other));
    scene.adapter.untaint_shed_image(other);
    assert!(
        scene.adapter.image_refused(other),
        "past the lifted cap the taint must stay (fail closed)"
    );
    assert!(!scene.adapter.shed_taint_lifted(other));
}

#[test]
fn review_taint_refused_begin_end_stays_liftable() {
    // JK-19b F1 pin: a bursting shed-tainted image's own later
    // calls refuse their BEGINs, so their ENDs arrive unmatched.
    // Those terminals keep the Contradiction disposition and
    // telemetry, but they are the taint working as intended, not
    // new evidence: the shed-taint must still lift.
    let mut scene = Scene::new(image_default());
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::Refused);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "a taint-derived terminal must not promote"
    );
    assert!(scene.adapter.shed_taint_lifted((COOKIE, EXEC)));
    let admitted = scene.fixture.admit();
    scene
        .adapter
        .attest_key(&admitted)
        .expect("lifted image attests");
}

#[test]
fn review_taint_dropped_begin_end_stays_liftable() {
    // JK-19b F1 pin, other derived shape: a BEGIN staged before
    // the shed-taint is dropped by it, so its END arrives
    // unmatched. Still taint-derived, never a promotion.
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "a dropped-open terminal must not promote"
    );
    let admitted = scene.fixture.admit();
    scene
        .adapter
        .attest_key(&admitted)
        .expect("lifted image attests");
}

#[test]
fn review_duplicate_terminal_after_derived_promotes() {
    // JK-19b F1 pin: derived absence is consumed on arrival. A
    // second terminal for one refused key is genuinely
    // duplicative and promotes the shed-taint to permanent.
    let mut scene = Scene::new(image_default());
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::Refused);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a duplicate terminal after a derived one promotes"
    );
    let admitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted)
    );
}

#[test]
fn review_derived_absence_is_image_scoped() {
    // JK-19b F1 pin: derived absence never crosses images. A
    // refused key of the shed image does not excuse another
    // image's unmatched terminal for the same native key.
    let mut scene = Scene::new(image_default());
    let other = (COOKIE + 11, EXEC);
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::Refused);
    let foreign_begin = begin_bytes_image(1, 1, create, 0, other);
    let foreign_end = end_bytes(&foreign_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&foreign_end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        scene.adapter.image_refused(other),
        "another image's unmatched terminal still taints"
    );
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "the shed image itself still lifts"
    );
    scene.adapter.untaint_shed_image(other);
    assert!(
        scene.adapter.image_refused(other),
        "the contradiction-tainted image never lifts"
    );
}

#[test]
fn object_journal_void_wiped_begin_end_stays_untainted() {
    // A neutral BEGIN wiped by a void leaves its terminal
    // expected-absent: the straddling END keeps the Contradiction
    // disposition and telemetry, but it is the void working as
    // intended, not new evidence, so it never permanently taints
    // the image. Only effect-neutral calls are excused (a
    // state-changing call that outlived its wipe is unattributed
    // state change); C_SignInit reads a binding without changing
    // later resolution.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS;
    let mut scene = Scene::new(image_default());
    let sign_init = function_id("C_SignInit");
    let mut begin = begin_bytes(1, 1, sign_init, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    scene.adapter.void_staged();
    let end = end_bytes(&begin, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "a void-wiped terminal must not taint"
    );
}

#[test]
fn object_journal_void_wiped_begin_abandon_stays_untainted() {
    // Abandon twin of the void-wipe twin above: a neutral BEGIN
    // wiped by a void leaves its ABANDON expected-absent too,
    // never a permanent taint.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
    let mut scene = Scene::new(image_default());
    let sign = function_id("C_Sign");
    let begin = begin_bytes(1, 1, sign, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    scene.adapter.void_staged();
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(
        scene.ingest(&abandon),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "a void-wiped abandon must not taint"
    );
}

#[test]
fn object_journal_void_staged_end_duplicate_still_taints() {
    // A call whose END was already staged before the void has no
    // terminal still to arrive: the void must not record it
    // expected-absent, so re-ingesting the same END after the void
    // still promotes the image (duplicates still promote, also on
    // the void path).
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    scene.adapter.void_staged();
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a duplicate terminal after a void still promotes"
    );
}

#[test]
fn object_journal_lifted_image_destroy_end_still_taints() {
    // A destroy dropped by a shed-taint must not ride the lift:
    // the lift clears the taint but purges non-neutral absences,
    // so the straddling END still taints instead of disappearing
    // a state change from the object model.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_DESTROY;
    let mut scene = Scene::new(image_default());
    let destroy = function_id("C_DestroyObject");
    let mut begin = begin_bytes(1, 1, destroy, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "precondition: the shed-taint lifts"
    );
    let end = end_bytes(&begin, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a lifted-image destroy terminal still taints"
    );
}

#[test]
fn void_wiped_destroy_end_disposes_without_taint() {
    // A void-wiped state-changing terminal is expected fallout of
    // fenced known loss, not new contradiction evidence: the void
    // already disclosed the loss, so the straddling END disposes
    // (never proves) with telemetry instead of tainting the image.
    // The disposed call stays unproven; only the image-wide taint
    // goes, so later births still succeed.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_DESTROY;
    let mut scene = Scene::new(image_default());
    let destroy = function_id("C_DestroyObject");
    let mut begin = begin_bytes(1, 1, destroy, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    scene.adapter.void_staged();
    let end = end_bytes(&begin, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "a void-wiped destroy terminal must not taint"
    );
    assert_eq!(
        scene
            .adapter
            .contradiction_diagnosis()
            .terminal_before_begin,
        1,
        "the disposal still counts telemetry"
    );
}

#[test]
fn void_wiped_destroy_abandon_disposes_without_taint() {
    // ABANDON half of the void-wipe destroy twin above: the void
    // records every wiped BEGIN expected-absent regardless of
    // function, so the straddling abandon disposes without taint.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
    let mut scene = Scene::new(image_default());
    let destroy = function_id("C_DestroyObject");
    let mut begin = begin_bytes(1, 1, destroy, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    scene.adapter.void_staged();
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST, (COOKIE, EXEC));
    assert_eq!(
        scene.ingest(&abandon),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "a void-wiped destroy abandon must not taint"
    );
    assert_eq!(
        scene
            .adapter
            .contradiction_diagnosis()
            .terminal_before_begin,
        1,
        "the disposal still counts telemetry"
    );
}

#[test]
fn scoped_wipe_destroy_end_disposes_without_taint() {
    // Scoped twin of the void-wipe destroy twin: a watchdog scoped
    // void sheds its stuck session the same way, so a state-changing
    // terminal arriving for a scoped-wiped BEGIN disposes without
    // tainting the image either.
    use super::joint_driver::JointVoidScope;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_DESTROY;
    let mut harness = OwnerHarness::new(image_default());
    let destroy = function_id("C_DestroyObject");
    let mut begin = begin_bytes(1, 1, destroy, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    let proof = harness.attest();
    harness.ingest(&begin);
    // Direct fixture ingests mark the stream broken; the watchdog
    // scenario models a linked lane with its stream position
    // intact, so clear the flag before the scoped break.
    harness.owner.adapter_mut().stream_broken = false;
    let key = proof.key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(true),
        "the scoped void applies"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    let end = end_bytes(&begin, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 50);
    assert_eq!(
        harness.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        !harness.owner.adapter().image_refused((COOKIE, EXEC)),
        "a scoped-wiped destroy terminal must not taint"
    );
}

#[test]
fn void_wiped_bad_return_end_disposes_without_taint() {
    // Return-axis twin of the void-wipe destroy disposal: a void-wiped
    // neutral call whose END reports a handle/session failure is the
    // same expected fallout (the void's fence and named gap already
    // disclose the loss), so it disposes with telemetry instead of
    // tainting. Mirrors the old bad-return pin's rig (C_SignInit +
    // OBJECT_HANDLE_INVALID) with the disposal contract.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS;
    let mut scene = Scene::new(image_default());
    let sign_init = function_id("C_SignInit");
    let mut begin = begin_bytes(1, 1, sign_init, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    scene.adapter.void_staged();
    let rv = pkcs11_types::CkRv::OBJECT_HANDLE_INVALID.0;
    let end = end_bytes(&begin, OBJECT_ACTION_ACCESS, rv, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "a void-wiped bad-return terminal must not taint"
    );
    assert_eq!(
        scene
            .adapter
            .contradiction_diagnosis()
            .terminal_before_begin,
        1,
        "the disposal still counts telemetry"
    );
}

#[test]
fn void_wiped_destroy_end_then_handle_reuse_rebinds_new_object() {
    // Post-disposal binding proof: a successful destroy straddling a
    // fenced void disposes (never proves), and a later create reusing
    // the same session+handle rebinds a NEW object instead of naming
    // the destroyed key. The safety is model-side, not claim-side:
    // the void retires the domain's live views, clears its bindings
    // and bumps its generation (fence_void -> outcome_lost(Voided) ->
    // void_bootstrap), so the reconversion above the fence mints
    // fresh. Same-key reconversion is the strongest case (shared
    // namespace); rebirth adds key separation on top.
    use crate::semantics_objects::{Lifetime, ObjectGap};
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_CREATE, OBJECT_ACTION_DESTROY};

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let destroy = function_id("C_DestroyObject");
    // Live object O1 minted on the CREATE result handle.
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let first = scene.seal(&bootstrap).expect("sole key seals");
    let destroyed = first
        .effects
        .effects
        .iter()
        .find_map(|effect| match effect {
            ObjectEffect::Created { object, .. } => Some(*object),
            _ => None,
        })
        .expect("the create effect names O1");
    {
        let before = scene.model.project();
        assert_eq!(
            before.object(destroyed).expect("O1 projects").lifetime,
            Lifetime::Live
        );
    }
    // A successful destroy straddles an H3-loss void: its BEGIN is
    // wiped and its END disposes without tainting. The kill names the
    // CREATE result handle the default END mints.
    let mut kill = begin_bytes(1, 2, destroy, 0);
    put_u64(&mut kill, 88, 0x9090_9090_9090_9090);
    kill[126] = 1;
    assert_eq!(scene.ingest(&kill), JournalDisposition::BeginAdmitted);
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    scene
        .seal_explicit(
            &loss,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("H3 loss voids");
    let fence = scene.adapter.consumed_through;
    let end = end_bytes(&kill, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 60);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "a void-wiped destroy terminal must not taint"
    );
    // The void retired O1 as lost; the disposed destroy proved
    // nothing, so O1 is never destroyed.
    {
        let lost = scene.model.project();
        assert_eq!(
            lost.object(destroyed)
                .expect("O1 survives the void")
                .lifetime,
            Lifetime::Retired(ObjectGap::OutcomeLost),
            "the void retires O1 as lost, never destroyed"
        );
    }
    // Reconversion reusing the same handle binds a new live object.
    scene.attest();
    let next = begin_bytes(1, 3, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let resume = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let reconverted = scene.seal_at(&resume, 7).expect("post-void history seals");
    assert!(
        !reconverted
            .effects
            .effects
            .iter()
            .any(|effect| matches!(effect, ObjectEffect::Destroyed { .. })),
        "the disposed destroy proves no destruction"
    );
    let rebound = reconverted
        .effects
        .effects
        .iter()
        .find_map(|effect| match effect {
            ObjectEffect::Created { object, .. } => Some(*object),
            _ => None,
        })
        .expect("the reconversion creates");
    assert_ne!(rebound, destroyed, "the reused handle names a new object");
    {
        let after = scene.model.project();
        assert_eq!(
            after.object(rebound).expect("new view").lifetime,
            Lifetime::Live
        );
        assert_eq!(
            after.object(destroyed).expect("old view").lifetime,
            Lifetime::Retired(ObjectGap::OutcomeLost)
        );
    }
}

#[test]
fn object_journal_lifted_dropped_destroy_abandon_still_taints() {
    // ABANDON half of the lifted-image destroy twin: the taint drop
    // records every open regardless of function, so only the lift
    // purge keeps a dropped destroy from riding the lift — the
    // abandon arrival consumes blindly, with no END-style gate.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
    let mut scene = Scene::new(image_default());
    let destroy = function_id("C_DestroyObject");
    let mut begin = begin_bytes(1, 1, destroy, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "precondition: the shed-taint lifts"
    );
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST, (COOKIE, EXEC));
    assert_eq!(
        scene.ingest(&abandon),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a lifted dropped-destroy abandon still taints"
    );
}

#[test]
fn object_journal_lifted_refused_destroy_terminals_still_taint() {
    // A destroy BEGIN refused while tainted records its key
    // expected-absent, so only the lift purge removes it. The END
    // leg would still taint through the arrival gate alone; the
    // ABANDON leg (fresh scene, since the END leg taints its
    // image) is the purge pin — without the purge the abandon is
    // excused and the image stays clean.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_DESTROY;
    let destroy = function_id("C_DestroyObject");
    let mut begin = begin_bytes(1, 1, destroy, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    let mut scene = Scene::new(image_default());
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    assert_eq!(scene.ingest(&begin), JournalDisposition::Refused);
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "precondition: the shed-taint lifts"
    );
    let end = end_bytes(&begin, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a lifted refused-destroy END still taints"
    );
    let mut scene = Scene::new(image_default());
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    assert_eq!(scene.ingest(&begin), JournalDisposition::Refused);
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "precondition: the shed-taint lifts"
    );
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST, (COOKIE, EXEC));
    assert_eq!(
        scene.ingest(&abandon),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a lifted refused-destroy abandon still taints"
    );
}

#[test]
fn object_journal_void_wiped_noend_begin_end_still_taints() {
    // A void wipe must not excuse what the live entry would reject:
    // a NO_END BEGIN wiped by a void is skipped like a staged
    // terminal, so its END still taints instead of being swallowed
    // as expected-absent.
    use p11scope_ebpf_common::object_journal::JOURNAL_BEGIN_NO_END;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS;
    let mut scene = Scene::new(image_default());
    let sign_init = function_id("C_SignInit");
    let mut begin = begin_bytes(1, 1, sign_init, JOURNAL_BEGIN_NO_END);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    scene.adapter.void_staged();
    let end = end_bytes(&begin, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a void-wiped NO_END terminal still taints"
    );
}

#[test]
fn object_journal_void_wiped_corroborated_begin_end_still_taints() {
    // A void wipe must not excuse what the live entry would reject:
    // an END for a corroborated return is a never-both
    // contradiction (CallAndEnd), so a corroborated BEGIN wiped by
    // a void is skipped and its END still taints.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS;
    let mut scene = Scene::new(image_default());
    let sign_init = function_id("C_SignInit");
    let mut begin = begin_bytes(1, 1, sign_init, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&begin, 0)),
        JournalDisposition::ReturnObserved
    );
    scene.adapter.void_staged();
    let end = end_bytes(&begin, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a void-wiped corroborated terminal still taints"
    );
}

#[test]
fn object_journal_void_staged_abandon_duplicate_still_taints() {
    // Abandon half of the staged-terminal filter: a call whose
    // ABANDON was already staged before the void has no terminal
    // still to arrive, so the void must not record it
    // expected-absent and re-ingesting the same ABANDON after the
    // void still promotes. A neutral function isolates the
    // staged-terminal arm from the effect-neutral filter.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
    let mut scene = Scene::new(image_default());
    let sign_init = function_id("C_SignInit");
    let begin = begin_bytes(1, 1, sign_init, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    scene.adapter.void_staged();
    assert_eq!(
        scene.ingest(&abandon),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a duplicate abandon after a void still promotes"
    );
}

#[test]
fn review2_localized_raw_refusal_during_shed_grace_stays_refused() {
    // Round-2 F1: a localized raw refusal during shed grace is
    // independent invalidation evidence. It must revoke shed-only
    // lift eligibility even though the image is already
    // shed-tainted, so the later timely-bind lift keeps the
    // image refused.
    let mut scene = Scene::new(image_default());
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    assert!(scene.adapter.image_refused((COOKIE, EXEC)));
    let failure = scene.adapter.refuse_disposed_raw(
        &mut scene.model,
        std::iter::once((COOKIE, EXEC)),
        false,
        JournalGap::ImageTainted,
    );
    assert_eq!(failure.gap, JournalGap::ImageTainted);
    assert!(
        !scene.adapter.invalidated,
        "a localized refusal never voids globally"
    );
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a localized raw refusal during shed grace makes the taint permanent"
    );
    assert!(!scene.adapter.shed_taint_lifted((COOKIE, EXEC)));
    let admitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted)
    );
}

#[test]
fn review2_negative_only_during_shed_grace_stays_refused() {
    // Round-2 F2: a negative-only invocation during shed grace is
    // independent invalidation evidence. The tainted-BEGIN
    // shortcut must not skip it: the record still interprets as
    // the invalidation signal and the taint turns permanent.
    use p11scope_ebpf_common::object_journal::JOURNAL_BEGIN_NO_END;

    // Untainted control: the same record shape is the genuine
    // valid NO_END signal.
    let mut control = Scene::new(image_default());
    let init = function_id("C_InitToken");
    let invoked = begin_bytes(1, 2, init, JOURNAL_BEGIN_NO_END);
    assert_eq!(
        control.ingest(&invoked),
        JournalDisposition::NegativeOnlyInvalidated
    );

    let mut scene = Scene::new(image_default());
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    assert!(scene.adapter.image_refused((COOKIE, EXEC)));
    let invoked = begin_bytes(1, 2, init, JOURNAL_BEGIN_NO_END);
    assert_eq!(
        scene.ingest(&invoked),
        JournalDisposition::NegativeOnlyInvalidated
    );
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "negative-only evidence during shed grace makes the taint permanent"
    );
    assert!(!scene.adapter.shed_taint_lifted((COOKIE, EXEC)));
    let admitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted)
    );
}

#[test]
fn review2_shed_after_negative_only_stays_refused() {
    // Round-2 F2 twin, other order: a negative-only invalidation
    // taints permanently first, so a later shed must not gain
    // lift eligibility.
    use p11scope_ebpf_common::object_journal::JOURNAL_BEGIN_NO_END;

    let mut scene = Scene::new(image_default());
    let init = function_id("C_InitToken");
    let invoked = begin_bytes(1, 2, init, JOURNAL_BEGIN_NO_END);
    assert_eq!(
        scene.ingest(&invoked),
        JournalDisposition::NegativeOnlyInvalidated
    );
    assert!(scene.adapter.image_refused((COOKIE, EXEC)));
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a shed after a negative-only invalidation must not gain lift eligibility"
    );
    assert!(!scene.adapter.shed_taint_lifted((COOKIE, EXEC)));
    let admitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted)
    );
}

#[test]
fn review2_tainted_begin_modeled_call_stays_liftable() {
    // Round-2 F2 guard pin: endpoint interpretation before the
    // tainted-BEGIN shortcut must not promote ordinary modeled
    // calls. Positive staging for a tainted image still refuses,
    // and the shed-taint still lifts.
    let mut scene = Scene::new(image_default());
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::Refused);
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "a refused modeled BEGIN must not promote"
    );
    assert!(scene.adapter.shed_taint_lifted((COOKIE, EXEC)));
    let admitted = scene.fixture.admit();
    scene
        .adapter
        .attest_key(&admitted)
        .expect("lifted image attests");
}

#[test]
fn object_journal_bounded_uppers_keep_max_only() {
    // I5: only the maximum bounded-loss upper is retained. Two
    // bounded losses across two seals must not grow a per-loss
    // vector; the fence needs the max alone.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(3);
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 40));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal covers through 2");
    for sequence in [2u64, 3] {
        let begin = begin_bytes(1, sequence, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        assert_eq!(
            scene.ingest_ordinary(ordinary_for(&begin, 0)),
            JournalDisposition::ReturnObserved
        );
        assert_eq!(
            scene.ingest(&abandon_bytes(
                1,
                sequence,
                JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
                (COOKIE, EXEC)
            )),
            JournalDisposition::AbandonStaged
        );
        let bootstrap = scene.bootstrap(proof, 0);
        scene.seal(&bootstrap).expect("bounded loss seals");
    }
    let state = scene.adapter.keys.get(&proof.key).expect("sealed key");
    // Return cuts 4 then 7: the retained max is 7, never a vector.
    assert_eq!(state.bounded_upper, Some(7));
}

#[test]
fn object_journal_refused_begin_propagates_invalidation_effects() {
    // I4: a capacity refusal retires live views; those retirement
    // effects must reach the seal's effects, never a dropped local.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 2,
            thread_floors: 8,
            refused_begins: 2,
            domain_keys: 4,
            image_sightings: 8,
        },
    );
    let proof = scene.attest_calls(2);
    scene.attest_session_function(0x1111_1111_1111_1111, "C_CreateObject");
    scene.attest_session_function(0x2222_2222_2222_2222, "C_CreateObject");
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 40));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("creation seals");
    assert_eq!(scene.model.project().objects.len(), 1);
    // Fill the open table, then one capacity refusal with a
    // corroborating return. The open begins carry distinct session
    // words so the return witnesses only the refused begin.
    let mut second = begin_bytes(1, 2, create, 0);
    put_u64(&mut second, 80, 0x1111_1111_1111_1111);
    let mut third = begin_bytes(1, 3, create, 0);
    put_u64(&mut third, 80, 0x2222_2222_2222_2222);
    assert_eq!(scene.ingest(&second), JournalDisposition::BeginAdmitted);
    assert_eq!(scene.ingest(&third), JournalDisposition::BeginAdmitted);
    let fourth = begin_bytes(1, 4, create, 0);
    assert_eq!(
        scene.ingest(&fourth),
        JournalDisposition::BeginRefusedCapacity
    );
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&fourth, 0)),
        JournalDisposition::ReturnObserved
    );
    // The frontier must cover the bound's authority before the seal
    // claims it.
    let mut pad = ordinary_for(&fourth, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene
        .seal(&bootstrap)
        .expect("refusal seals with its bound");
    assert!(
        success.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Retired {
                reason: super::ObjectGap::PendingCapacity,
                ..
            }
        )),
        "retirement reaches seal effects: {:?}",
        success.effects.effects
    );
}

#[test]
fn object_journal_long_open_call_spans_seals() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // One neutral call held open across fifty seals while fifty
    // creations complete: the watermark holds the span, every seal
    // lists the held call, and the late terminal settles it without
    // disturbing settled history. The held call is neutral (a slow
    // operation), since a held creation would genuinely collide with
    // everything inside its span.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(50);
    scene.attest_function("C_Sign");
    let create = function_id("C_CreateObject");
    let sign = function_id("C_Sign");
    let held = begin_bytes(1, 1, sign, 0);
    scene.ingest(&held);
    let bootstrap = scene.bootstrap(proof, 0);
    let mut settled_total = 0;
    for sequence in 2..=51u64 {
        let begin = begin_bytes(1, sequence, create, 0);
        scene.ingest(&begin);
        // Distinct result handles: fifty-one creates minting one
        // handle would be genuinely contradictory aliasing.
        let mut end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
        put_u64(&mut end, 24 + 368 + 32, 0x9000_0000_0000_0000 + sequence);
        scene.ingest(&end);
        let sealed = scene.seal(&bootstrap).expect("span seal passes");
        // The open list is cumulative: every seal lists the held call
        // while newly settling exactly its own pair.
        assert_eq!(sealed.prefix.open_keys().len(), 1);
        settled_total += sealed.prefix.settled().len();
    }
    assert_eq!(settled_total, 51);
    // The watermark held everything: nothing applied yet.
    assert!(scene.model.project().objects.is_empty());
    scene.ingest(&end_bytes_absent(&held, 0, ENTRY_NS + 90));
    let closed = scene.seal(&bootstrap).expect("closing seal passes");
    assert!(closed.prefix.open_keys().is_empty());
    assert_eq!(scene.model.project().objects.len(), 50);
}

#[test]
fn object_journal_settle_bootstrap_rejection_fails_the_seal() {
    // I1: a seal whose required bootstrap authority the model
    // rejects fails (ModelRefused) instead of succeeding with the
    // rejection riding along: no frontier advance, no pruning,
    // staged inputs kept for a later seal.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 40));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal passes");
    assert!(scene.adapter.open.is_empty());
    // A model-side refusal the adapter mirror never drove: an
    // unbound refused begin fences the model's authority.
    let domain = super::ObjectDomain::sealed(&proof);
    let _ = scene.model.note_refused_begin(
        domain,
        super::RefCut::reference(99),
        scene.adapter.ledger_mut(),
    );
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let failure = scene
        .seal(&bootstrap)
        .expect_err("rejected authority fails the seal");
    assert_eq!(failure.gap, JournalGap::ModelRefused);
    // Nothing advanced, nothing pruned, nothing tainted: the key
    // can seal again once authority clears.
    let state = scene.adapter.keys.get(&proof.key).expect("sealed key");
    assert_eq!(state.sealed_through, 2);
    assert!(!state.refused && !state.tainted);
    assert!(!scene.adapter.open.is_empty());
}

#[test]
fn object_journal_settle_prefix_contradiction_fails_the_seal() {
    // I1: a seal whose open alignment the model contradicts fails
    // (ModelRefused) — including a continuation seal, which claims
    // no new bootstrap but still requires the model's agreement on
    // the listed opens.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function_n("C_Sign", 2);
    let sign = function_id("C_Sign");
    scene.ingest(&begin_bytes(1, 1, sign, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    let held = scene.seal(&bootstrap).expect("open call seals held");
    let ticket = held.prefix.settled()[0].ticket;
    // The model's custody diverges behind the adapter's back: the
    // ticket the adapter still lists as open is gone.
    let _ = scene.model.outcome_lost(
        crate::semantics_objects::LostOutcome::Ticket(ticket, super::RefCut::reference(999)),
        scene.adapter.ledger_mut(),
    );
    scene.ingest(&begin_bytes(1, 2, sign, 0));
    let failure = scene
        .seal(&bootstrap)
        .expect_err("contradicted alignment fails the seal");
    assert_eq!(failure.gap, JournalGap::ModelRefused);
    let state = scene.adapter.keys.get(&proof.key).expect("sealed key");
    assert_eq!(state.sealed_through, 1);
    assert!(!state.refused && !state.tainted);
}

#[test]
fn object_journal_fence_is_strictly_above_birth() {
    // I1: the derived fence strictly increments the birth. Absence
    // births at cut 5 with history above; the seal claims 6, never 5.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let template = begin_bytes(1, 1, create, 0);
    for _ in 1..=5u64 {
        let mut seen = ordinary_for(&template, 0);
        seen.slot = 99;
        scene.ingest_algorithm_quiet(seen);
    }
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let evidence = SessionBirthEvidence::scripted(
        (COOKIE, EXEC),
        p11scope_ebpf_common::journal_marker::MARKER_UNPUBLISHED,
        0,
        scene.closure_generation(),
        1,
    );
    let grant = SessionBirthGrant::scripted_with_evidence(
        proof,
        BirthKind::AbsenceAppearance,
        5,
        scene.closure_generation(),
        evidence,
    );
    let birth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("absence attests at 5");
    let success = scene.seal(&birth).expect("birth seals");
    assert_eq!(success.prefix.birth_cut(), 5);
    assert_eq!(success.prefix.bootstrap_cut(), Some(6));
}

#[test]
fn object_journal_model_floors_refuse_cut_exhaustion() {
    // Carryover 7: the derived floor is strictly above every
    // authority bound, and cut-space exhaustion refuses explicitly
    // instead of saturating (an unchanged MAX frontier must never
    // pass again). The seal's floor inputs never exceed the
    // consumed frontier, so exhaustion is unreachable end to end;
    // this pins the real derivation helper the seal calls.
    assert_eq!(derive_model_floors(5, 3, 0, None, &[]), Ok(6));
    assert_eq!(derive_model_floors(5, 9, 7, Some(4), &[6]), Ok(10));
    assert_eq!(
        derive_model_floors(5, 9, 7, Some(u64::MAX), &[]),
        Err(JournalGap::CutExhausted)
    );
    assert_eq!(
        derive_model_floors(u64::MAX, 0, 0, None, &[]),
        Err(JournalGap::CutExhausted)
    );
    assert_eq!(
        derive_model_floors(0, 0, 0, None, &[u64::MAX]),
        Err(JournalGap::CutExhausted)
    );
}

#[test]
fn object_journal_held_below_floors_continues_without_claim() {
    // I1: held calls pinning below the floors make the seal a
    // continuation: no new bootstrap is claimed (None), the model
    // keeps its floor, and no doomed fence draws a refusal.
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 2,
            thread_floors: 8,
            refused_begins: 2,
            domain_keys: 4,
            image_sightings: 8,
        },
    );
    let proof = scene.attest();
    scene.attest_session_function(0x1111_1111_1111_1111, "C_CreateObject");
    scene.attest_session_function(0x2222_2222_2222_2222, "C_CreateObject");
    let create = function_id("C_CreateObject");
    let mut first = begin_bytes(1, 1, create, 0);
    put_u64(&mut first, 80, 0x1111_1111_1111_1111);
    let mut second = begin_bytes(1, 2, create, 0);
    put_u64(&mut second, 80, 0x2222_2222_2222_2222);
    scene.ingest(&first);
    scene.ingest(&second);
    let third = begin_bytes(1, 3, create, 0);
    assert_eq!(
        scene.ingest(&third),
        JournalDisposition::BeginRefusedCapacity
    );
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&third, 0)),
        JournalDisposition::ReturnObserved
    );
    let mut pad = ordinary_for(&third, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("continuation seals");
    assert_eq!(success.prefix.bootstrap_cut(), None);
    assert!(
        !success.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: super::ObjectGap::BootstrapRefused
            }
        )),
        "no doomed fence, no refusal: {:?}",
        success.effects.effects
    );
    assert!(scene.adapter.refused.is_empty());
}

#[test]
fn object_journal_late_terminal_emits_delta() {
    // I2: a terminal arriving after its BEGIN's first seal appears in
    // the closing prefix as an explicit terminal delta — H9's
    // delivery contract, not just the model result.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_Sign");
    // The held call is neutral (a slow operation), mirroring the
    // long-open test: a held creation would genuinely collide.
    let sign = function_id("C_Sign");
    let begin = begin_bytes(1, 1, sign, 0);
    scene.ingest(&begin);
    let bootstrap = scene.bootstrap(proof, 0);
    let held = scene.seal(&bootstrap).expect("open call seals held");
    assert_eq!(held.prefix.settled().len(), 1);
    let ticket = held.prefix.settled()[0].ticket;
    assert_eq!(held.prefix.settled()[0].end_cut, None);
    assert_eq!(
        scene.ingest(&end_bytes_absent(&begin, 0, ENTRY_NS + 90)),
        JournalDisposition::EndStaged
    );
    let closed = scene.seal(&bootstrap).expect("closing seal passes");
    assert!(closed.prefix.open_keys().is_empty());
    let delta = closed
        .prefix
        .settled()
        .iter()
        .find(|summary| summary.ticket == ticket)
        .expect("closing prefix carries the terminal delta");
    assert_eq!(delta.begin_cut, 1);
    assert_eq!(delta.end_cut, Some(scene.adapter.consumed_through));
    assert!(!delta.abandoned);
}

#[test]
fn object_journal_production_birth_requires_session_evidence() {
    // C1: the production constructor takes a Session-owned birth
    // grant; there is no grantless stream-inference path (it does not
    // compile). A grant consistent with retained truth attests and
    // seals; inconsistent or stale grants refuse at the backstop.
    // Production grants mint only through the Session issuance
    // capability, which has no issuance site until the H8-D native
    // witnesses wire — so production attestation fails closed.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, create, 0));
    scene.install_observed_closure();
    let grant =
        SessionBirthGrant::scripted(proof, BirthKind::ExecMarker, 0, scene.closure_generation());
    let birth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("consistent grant attests");
    scene.seal(&birth).expect("granted birth seals");
    // The image was sighted at 1, so an exec claim at cut 1 refuses
    // even with a grant in hand: the grant is checked, not trusted.
    let inconsistent =
        SessionBirthGrant::scripted(proof, BirthKind::ExecMarker, 1, scene.closure_generation());
    assert_eq!(
        BootstrapReceipt::attest(&scene.adapter, &inconsistent),
        Err(BirthRefusal::NoveltyBroken)
    );
    // A grant under a non-live generation refuses at the constructor.
    let aux = AttestationFixture::new(image_default());
    let stale = SessionBirthGrant::scripted(
        proof,
        BirthKind::ExecMarker,
        0,
        aux.attachment().generation(),
    );
    assert_eq!(
        BootstrapReceipt::attest(&scene.adapter, &stale),
        Err(BirthRefusal::ClosureStale)
    );
}

#[test]
fn object_journal_closure_reattest_requires_fresh_session_evidence() {
    // C1: installing a new closure retires the old grant.
    // Re-attesting with the old grant refuses; only a fresh grant
    // under the live generation (fresh Session attachment evidence)
    // attests.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, create, 0));
    scene.install_observed_closure();
    let old_grant =
        SessionBirthGrant::scripted(proof, BirthKind::ExecMarker, 0, scene.closure_generation());
    BootstrapReceipt::attest(&scene.adapter, &old_grant).expect("observed grant attests");
    let aux = AttestationFixture::new(image_default());
    assert!(
        scene
            .adapter
            .install_closure_grant(&SessionClosureGrant::observe(aux.attachment()))
    );
    assert_eq!(
        BootstrapReceipt::attest(&scene.adapter, &old_grant),
        Err(BirthRefusal::ClosureStale)
    );
    let fresh = SessionBirthGrant::scripted(
        proof,
        BirthKind::ExecMarker,
        0,
        aux.attachment().generation(),
    );
    BootstrapReceipt::attest(&scene.adapter, &fresh).expect("fresh grant attests");
}

#[test]
fn object_journal_birth_grant_evidence_is_checked() {
    // C1: the grant's Session-observed native evidence is CHECKED at
    // attestation, not just carried. Each corruption below refuses
    // with EvidenceMismatch; canonical evidence attests. Marker
    // words use the real native encoding (low two bits state).
    use p11scope_ebpf_common::journal_marker::{MARKER_DIRTY, MARKER_UNPUBLISHED, ready_word};
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    // Ordinal 1 observes the image without affecting it (proved
    // irrelevant), so absence can birth at cut 1; the BEGIN at 2
    // keeps exec novel only at cut 0.
    let mut seen = ordinary_for(&begin, 0);
    seen.slot = 99;
    scene.ingest_algorithm_quiet(seen);
    scene.ingest(&begin);
    let image = (COOKIE, EXEC);
    let ready = ready_word(EXEC);
    let closure = scene.closure_generation();
    let bad_exec = [
        // Wrong observed image.
        SessionBirthEvidence::scripted((COOKIE + 1, EXEC), ready, 0, closure, 1),
        // Zero custody binds nothing.
        SessionBirthEvidence::scripted(image, ready, 0, closure, 0),
        // A tripped admission latch withholds birth.
        SessionBirthEvidence::scripted(image, ready, 1, closure, 1),
        // Unpublished is not an exec publication.
        SessionBirthEvidence::scripted(image, MARKER_UNPUBLISHED, 0, closure, 1),
        // A scope-dirtied marker is not an exec publication.
        SessionBirthEvidence::scripted(image, MARKER_DIRTY, 0, closure, 1),
        // An invalid marker word refuses.
        SessionBirthEvidence::scripted(image, ready | 1, 0, closure, 1),
        // The marker names another exec id.
        SessionBirthEvidence::scripted(image, ready_word(EXEC + 1), 0, closure, 1),
        // The exec did not happen under this closure.
        SessionBirthEvidence::scripted(image, ready, 0, closure.wrapping_add(1), 1),
    ];
    for evidence in bad_exec {
        let grant = SessionBirthGrant::scripted_with_evidence(
            proof,
            BirthKind::ExecMarker,
            0,
            scene.closure_generation(),
            evidence,
        );
        assert_eq!(
            BootstrapReceipt::attest(&scene.adapter, &grant),
            Err(BirthRefusal::EvidenceMismatch)
        );
    }
    // Absence requires the unmarked word: READY, dirty and
    // invalid words all refuse as absence evidence.
    for word in [ready, MARKER_DIRTY, ready | 1] {
        let evidence = SessionBirthEvidence::scripted(image, word, 0, closure, 1);
        let grant = SessionBirthGrant::scripted_with_evidence(
            proof,
            BirthKind::AbsenceAppearance,
            1,
            scene.closure_generation(),
            evidence,
        );
        assert_eq!(
            BootstrapReceipt::attest(&scene.adapter, &grant),
            Err(BirthRefusal::EvidenceMismatch)
        );
    }
    // Canonical evidence attests both kinds.
    for birth in [BirthKind::ExecMarker, BirthKind::AbsenceAppearance] {
        let cut = u64::from(birth == BirthKind::AbsenceAppearance);
        let grant = SessionBirthGrant::scripted(proof, birth, cut, scene.closure_generation());
        BootstrapReceipt::attest(&scene.adapter, &grant).expect("canonical evidence attests");
    }
}

/// C1 genuine-producer rig: the birth-row publisher fixture runs
/// the REAL marker leaves over real rows and dumps native bytes.
/// Only the argv parameters are injected; every dumped byte comes
/// from the production publication/dirty/admission
/// implementation. See
/// `tests/fixtures/object-journal/birth_row_publisher.c`.
/// Exposed `pub(crate)` so H9 Joint tests can bootstrap from the
/// same genuine-producer chain as T3 founding (see
/// `object_journal_session_exec_birth_observes_genuine_producers`).
pub(crate) struct NativePublisher {
    _dir: tempfile::TempDir,
    binary: std::path::PathBuf,
}

impl NativePublisher {
    pub(crate) fn build() -> Self {
        let dir = tempfile::tempdir().expect("publisher directory");
        let binary = dir.path().join("birth-row-publisher");
        let output = std::process::Command::new("clang-18")
            .args([
                "-O2",
                "-g",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-I",
                "crates/ebpf/native",
                "tests/fixtures/object-journal/birth_row_publisher.c",
                "-o",
            ])
            .arg(&binary)
            .output()
            .expect("execute clang-18");
        assert!(
            output.status.success(),
            "publisher compile: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Self { _dir: dir, binary }
    }

    /// Run the publisher and parse the ROW/CTL hex dumps into the
    /// native structs (little-endian u64 cells, matching the C
    /// layouts byte for byte). Returns the row, the control row,
    /// and the native win count.
    pub(crate) fn publish(
        &self,
        args: &[&str],
    ) -> (
        p11scope_ebpf_common::InstanceRecord,
        p11scope_ebpf_common::JournalAdmissionControl,
        u64,
    ) {
        let output = std::process::Command::new(&self.binary)
            .args(args)
            .output()
            .expect("execute publisher");
        assert!(
            output.status.success(),
            "publisher [{}]: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("publisher utf8");
        let mut row = None;
        let mut control = None;
        let mut wins = None;
        for line in stdout.lines() {
            if let Some(hex) = line.strip_prefix("ROW ") {
                row = Some(parse_published_row(hex));
            } else if let Some(hex) = line.strip_prefix("CTL ") {
                control = Some(parse_published_control(hex));
            } else if let Some(count) = line.strip_prefix("WINS ") {
                wins = Some(count.parse::<u64>().expect("wins integer"));
            }
        }
        (
            row.expect("ROW dump"),
            control.expect("CTL dump"),
            wins.expect("WINS dump"),
        )
    }

    /// Run the publisher with the `exec_attach_gen` word stamped:
    /// the argv-settled exec stamp the generation comparison pins.
    /// Short argv pads with zeros through `nopub` so the stamp
    /// always lands in the sixth slot.
    pub(crate) fn publish_stamped(
        &self,
        args: &[&str],
        stamp: u64,
    ) -> (
        p11scope_ebpf_common::InstanceRecord,
        p11scope_ebpf_common::JournalAdmissionControl,
        u64,
    ) {
        let stamp_arg = stamp.to_string();
        let mut full: Vec<&str> = args.to_vec();
        while full.len() < 5 {
            full.push("0");
        }
        full.push(&stamp_arg);
        self.publish(&full)
    }
}

/// Parse one publisher hex dump (bytes in memory order) into
/// little-endian u64 cells.
fn parse_hex_cells(hex: &str, cells: usize, what: &str) -> Vec<u64> {
    assert_eq!(hex.len(), cells * 16, "{what} hex length");
    let bytes: Vec<u8> = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("hex byte"))
        .collect();
    bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|chunk| u64::from_le_bytes(*chunk))
        .collect()
}

/// 8 slot_plus1 + 8 epoch + flags + exec_attach_gen + marker.
fn parse_published_row(hex: &str) -> p11scope_ebpf_common::InstanceRecord {
    let cells = parse_hex_cells(hex, 19, "ROW");
    p11scope_ebpf_common::InstanceRecord {
        slot_plus1: cells[0..8].try_into().expect("slots"),
        epoch: cells[8..16].try_into().expect("epochs"),
        flags: cells[16],
        exec_attach_gen: cells[17],
        journal_bootstrap: cells[18],
    }
}

fn parse_published_control(hex: &str) -> p11scope_ebpf_common::JournalAdmissionControl {
    let cells = parse_hex_cells(hex, 2, "CTL");
    p11scope_ebpf_common::JournalAdmissionControl {
        spent: cells[0],
        failed: cells[1],
    }
}

/// Birth-row reader over one publisher dump: the rows a real
/// native publication left behind.
pub(crate) struct NativeBirthRows {
    pub(crate) row: p11scope_ebpf_common::InstanceRecord,
    pub(crate) control: p11scope_ebpf_common::JournalAdmissionControl,
}

impl crate::attach::BirthRowReader for NativeBirthRows {
    fn read_marker_row(
        &mut self,
    ) -> Result<p11scope_ebpf_common::InstanceRecord, crate::attach::BirthRowError> {
        Ok(self.row)
    }

    fn read_admission_control(
        &mut self,
    ) -> Result<p11scope_ebpf_common::JournalAdmissionControl, crate::attach::BirthRowError> {
        Ok(self.control)
    }
}

/// Failure-injecting reader: a missing side reads back unreadable
/// (map error, short buffer). Only the ERROR is injected; a
/// present side carries real published bytes.
struct FaultyRows {
    row: Option<p11scope_ebpf_common::InstanceRecord>,
    control: Option<p11scope_ebpf_common::JournalAdmissionControl>,
}

impl crate::attach::BirthRowReader for FaultyRows {
    fn read_marker_row(
        &mut self,
    ) -> Result<p11scope_ebpf_common::InstanceRecord, crate::attach::BirthRowError> {
        self.row.ok_or(crate::attach::BirthRowError::Unreadable)
    }

    fn read_admission_control(
        &mut self,
    ) -> Result<p11scope_ebpf_common::JournalAdmissionControl, crate::attach::BirthRowError> {
        self.control.ok_or(crate::attach::BirthRowError::Unreadable)
    }
}

/// One watched-file load through the PRODUCTION scan protocol.
/// The I/O values enter through `acquire_test_scan` (the same
/// seam every router test uses: no userspace-runnable producer
/// exists for BPF map scans — the live path is `scan_image`,
/// UNRUN here), and the proof still passes all of `scan_with`'s
/// checks before the real router joins it.
const SCAN_FILE: u32 = 3;
const SCAN_BASE: u64 = 0x8000_0000;

fn scan_ranges_full() -> Vec<crate::discovery::instances::MapRange> {
    use crate::discovery::instances::MapRange;
    vec![
        MapRange::new(SCAN_BASE, SCAN_BASE + 0x1000, 0, false),
        MapRange::new(SCAN_BASE + 0x1000, SCAN_BASE + 0x2000, 0x1000, true),
        MapRange::new(SCAN_BASE + 0x2000, SCAN_BASE + 0x3000, 0x2000, false),
    ]
}

fn absence_maps_entry(
    start: u64,
    end: u64,
    major: u64,
    minor: u64,
    inode: u64,
) -> p11scope_manifest::maps::MapEntry {
    p11scope_manifest::maps::MapEntry {
        start,
        end,
        file_offset: 0,
        permissions: *b"r-xp",
        device: p11scope_manifest::maps::Device { major, minor },
        inode,
        raw_path: None,
    }
}

/// A complete process enumeration with no watched-provider
/// mapping: exe/libc/stack-style entries under unrelated
/// identities.
fn absence_entries_free() -> Vec<p11scope_manifest::maps::MapEntry> {
    vec![
        absence_maps_entry(0x400000, 0x401000, 8, 2, 1001),
        absence_maps_entry(0x7f00_0000, 0x7f00_1000, 8, 2, 2002),
        absence_maps_entry(0x7fff_0000, 0x7fff_1000, 0, 0, 0),
    ]
}

/// The mremap shape: the SAME file-backed watched mapping moved
/// to disjoint addresses. Identity decides, never addresses: this
/// enumeration is not provider-free.
fn absence_entries_mremapped() -> Vec<p11scope_manifest::maps::MapEntry> {
    let mut entries = absence_entries_free();
    entries.push(absence_maps_entry(
        SCAN_BASE + 0x50000,
        SCAN_BASE + 0x51000,
        8,
        1,
        999,
    ));
    entries
}

fn absence_watched_keys() -> Vec<p11scope_manifest::maps::ObjectKey> {
    vec![p11scope_manifest::maps::ObjectKey {
        device: p11scope_manifest::maps::Device { major: 8, minor: 1 },
        inode: 999,
    }]
}

fn absence_watched_identity() -> crate::discovery::instances::MappedFileIdentity {
    crate::discovery::instances::MappedFileIdentity {
        dev: 0x801,
        ino: 999,
    }
}

/// One sealed negative witness through the PRODUCTION absence
/// protocol: the enumeration, attach cell and confirmation enter
/// through `acquire_test_absence` (the same seam shape every
/// scan test uses), and the witness still passes all of
/// `prove_absence_with`'s checks. Confirmation matches the
/// watched identity (a moved mapping confirms; a provider-free
/// enumeration consults no candidate at all).
fn absence_proof(
    domain: NativeDomainId,
    cookie: u64,
    file_slot: u32,
    local: u64,
    attach: u64,
    entries: Vec<p11scope_manifest::maps::MapEntry>,
    fence: u64,
) -> crate::attach::image_query::ImageAbsenceProof {
    crate::attach::image_query::acquire_test_absence(
        domain,
        ImageIdentity {
            task_cookie: cookie,
            exec_id: EXEC,
        },
        file_slot,
        crate::attach::image_query::CompleteEpochs {
            local,
            global: 0,
            fault: 0,
            sticky: 0,
            record_flags: 0,
        },
        entries,
        attach,
        absence_watched_keys(),
        absence_watched_identity(),
        |_, _| Ok(absence_watched_identity()),
        fence,
    )
    .expect("provider-free enumeration seals")
}

fn scan_proof(
    domain: NativeDomainId,
    cookie: u64,
    file_slot: u32,
    local: u64,
    ranges: Vec<crate::discovery::instances::MapRange>,
    fence: u64,
) -> crate::attach::image_query::ImageScanProof {
    scan_proof_at_fault(domain, cookie, file_slot, local, ranges, fence, 0)
}

fn scan_proof_at_fault(
    domain: NativeDomainId,
    cookie: u64,
    file_slot: u32,
    local: u64,
    ranges: Vec<crate::discovery::instances::MapRange>,
    fence: u64,
    fault: u64,
) -> crate::attach::image_query::ImageScanProof {
    crate::attach::image_query::acquire_test_scan(
        domain,
        ImageIdentity {
            task_cookie: cookie,
            exec_id: EXEC,
        },
        file_slot,
        crate::attach::image_query::CompleteEpochs {
            local,
            global: 0,
            fault,
            sticky: 0,
            record_flags: 0,
        },
        ranges,
        fence,
    )
    .expect("stable scan seals")
}

fn scan_router(domain: NativeDomainId) -> crate::discovery::instances::InstanceRouter {
    crate::discovery::instances::InstanceRouter::new(
        domain,
        crate::discovery::instances::RouterLimits::default(),
    )
}

#[test]
fn object_journal_session_bindings_are_genuine() {
    // C1: no scripted() binding constructors anywhere in this
    // module — happy-path bindings traverse the coordinator's real
    // bind proof, and refusal crosses are genuine bindings paired
    // against foreign admissions (never fabricated namings).
    let source =
        crate::test_support::split_sources::read_enumerated("src/semantics_objects/journal.rs");
    // The needle is assembled so this probe does not trip on its
    // own mention of the constructor it forbids.
    let needle = ["SemanticCallerBinding", "scripted"].join("::");
    assert!(
        !source.contains(&needle),
        "scripted bindings remain in the journal module"
    );
}

#[test]
fn unjournaled_normalization_precedes_adapter_sightings_and_key_accounting() {
    use p11scope_ebpf_common::object_journal::{JOURNAL_END_UNJOURNALED, pack_compact_end};
    // Composed decoder/adapter coverage only: no producer, live Session,
    // kernel Q attestation or semantic object-tail authority is activated.
    for absent in [false, true] {
        let begin = begin_bytes(
            1,
            1,
            function_id(if absent { "C_Sign" } else { "C_CreateObject" }),
            0,
        );
        let full = if absent {
            end_bytes_absent(&begin, 0, ENTRY_NS + 100)
        } else {
            end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 100)
        };
        for compact in [false, true] {
            let mut wire = if compact {
                pack_compact_end(1, 1, full[5], &full[24..])
                    .unwrap()
                    .to_vec()
            } else {
                full.to_vec()
            };
            wire[5] |= JOURNAL_END_UNJOURNALED;
            wire[8..24].fill(0);
            for bounded in [false, true] {
                let mut scene = Scene::new(image_default());
                let _proof = scene.attest();
                scene.bind_session_drain();
                let keys_before = scene.adapter.keys.len();
                assert!(scene.adapter.sightings.is_empty());
                if bounded {
                    let mut drain = crate::events::EventDrain::over_test_domain(
                        BusyScript::new(vec![wire.clone()]),
                        scene.retained_events.id(),
                    );
                    assert_eq!(
                        scene.drain_bounded_to(&mut drain, 8).unwrap(),
                        (false, false)
                    );
                    assert_eq!(drain.malformed(), 0);
                    assert_eq!(
                        crate::events::BoundedRecordSource::consumer(drain.source()),
                        8
                    );
                } else {
                    let mut drain = crate::events::EventDrain::over_test_domain(
                        crate::events::ScriptedRecords::records([wire.clone()], 1),
                        scene.retained_events.id(),
                    );
                    let collection = scene.adapter.collect_from_drain(
                        &mut drain,
                        &scene.descriptors,
                        Some(1),
                        &ScriptedFaultCell::steady(0),
                        scene.fixture.h0_allocated_below(),
                    );
                    assert_eq!((collection.ingested, collection.ordinary), (0, 1));
                    assert_eq!(collection.malformed_delta, 0);
                    assert_eq!(collection.discarded_delta, 0);
                }
                assert_eq!(scene.adapter.consumed_through, 1);
                let sighting = scene.adapter.sightings.get(&(COOKIE, EXEC)).unwrap();
                assert_eq!(sighting.first_seen, 1);
                assert_eq!(sighting.first_affecting, Some(1));
                assert_eq!(scene.adapter.sightings.len(), 1);
                assert_eq!(scene.adapter.keys.len(), keys_before);
                assert!(scene.adapter.open.is_empty());
                assert!(scene.adapter.floors.is_empty());
                assert!(scene.adapter.physical_return_floors.is_empty());
                assert!(scene.adapter.refused.is_empty());
                assert!(!scene.adapter.is_tainted((COOKIE, EXEC)));
            }
        }
    }
}

#[test]
fn joint_ordinary_async_target_cannot_make_a_quiet_sighting() {
    // target_function names an async target argument, not this
    // physical endpoint. Trusting it could hide affecting history
    // underneath an absence birth cut before any H3 admission.
    let mut scene = Scene::new(image_default());
    let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
    let mut event = ordinary_for(&begin, 0);
    event.target_function = function_id("C_GetInfo");
    scene.ingest_ordinary(event);
    let sighting = scene.adapter.sightings.get(&(COOKIE, EXEC)).unwrap();
    assert_eq!(sighting.first_seen, 1);
    assert_eq!(
        sighting.first_affecting,
        Some(1),
        "unadmitted ordinary input cannot be narrowed by an async target argument",
    );
}

#[test]
fn joint_key_binding_precedes_ingest_without_claiming_original_start() {
    let mut scene = Scene::new(image_default());
    let begin = begin_bytes(1, 1, function_id("C_CreateObject"), 0);
    let end = end_bytes(
        &begin,
        p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE,
        0,
        ENTRY_NS + 100,
    );
    let JournalRecord::End(end) = decode_journal_record(&end, &scene.descriptors).unwrap() else {
        panic!("END");
    };
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", end.payload_base().event);
    let proof = scene.adapter.bind_admitted_key(&admitted).unwrap();
    assert_eq!(
        scene.adapter.claim_counts, 0,
        "binding grants no invocation claim"
    );
    assert!(scene.adapter.open.is_empty());
    scene.ingest(&begin);
    assert_eq!(scene.adapter.attest_key(&admitted).unwrap(), proof);
    assert_eq!(
        scene.adapter.claim_counts, 1,
        "normal attestation claims after the original START"
    );
}

/// One cost scene with `retained` staged begins: the first 4,096 fill
/// the open table, the rest (up to 1,024) the refused shelf. Every
/// disposition is pinned, so the setup cannot silently degrade.
fn keepup_scene_with_retained(retained: usize) -> Scene {
    assert!(
        retained <= 5_120,
        "the refused shelf refuses to taint past 5,120"
    );
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    for thread in 1..=retained as u64 {
        let begin = begin_bytes(thread, 1, create, 0);
        let expected = if thread <= 4_096 {
            JournalDisposition::BeginAdmitted
        } else {
            JournalDisposition::BeginRefusedCapacity
        };
        assert_eq!(scene.ingest(&begin), expected);
    }
    assert_eq!(scene.adapter.open.len(), retained.min(4_096));
    assert_eq!(scene.adapter.refused.len(), retained.saturating_sub(4_096));
    scene
}

/// File `n` paired claims against the scene's retained begins: bare
/// attests queue the admissions, then pairing binds each to its
/// retained fingerprint and files its claim.
fn keepup_attest_paired(scene: &mut Scene, n: usize) {
    for _ in 0..n {
        scene.attest();
    }
    scene.prepare_claims();
}

/// One fresh-fingerprint admission that bypasses pairing (pairing
/// expects admission success): a begin that was never ingested,
/// reconstructed into its original event.
fn keepup_admit_fresh(scene: &mut Scene, thread: u64) -> AdmittedInstanceCall {
    use p11scope_ebpf_common::object_journal::decode_journal_record;
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(thread, 1, create, 0);
    let record = decode_journal_record(&begin, &scene.descriptors).expect("fresh begin decodes");
    let JournalRecord::Begin(vbegin) = record else {
        panic!("fresh begin decodes as a begin");
    };
    let event = original_for_validated_begin(&vbegin);
    scene.fixture.admit_original_event("C_CreateObject", event)
}

/// The old retained census as an oracle: unconverted opens plus
/// refused begins per entry-invariant identity, recomputed from
/// scratch.
fn naive_retained_counts(adapter: &JournalAdapter) -> BTreeMap<CallIdentity, usize> {
    let mut counts = BTreeMap::new();
    for entry in adapter.open.values() {
        if entry.converted_ticket.is_none() {
            *counts.entry(identity_of_begin(&entry.begin)).or_default() += 1;
        }
    }
    for refused in &adapter.refused {
        *counts.entry(refused.identity()).or_default() += 1;
    }
    counts
}

/// The index's per-identity member counts, after checking that every
/// open member names a live unconverted entry of that identity and
/// every refused member a held refused shape of it.
fn indexed_retained_counts(adapter: &JournalAdapter) -> BTreeMap<CallIdentity, usize> {
    assert!(!adapter.retained_census_drift, "census never drifts");
    for (identity, members) in &adapter.retained_counts {
        for member in members {
            match member {
                RetainedMember::Open(native) => {
                    let entry = adapter.open.get(native).expect("open member staged");
                    assert!(entry.converted_ticket.is_none(), "open member unconverted");
                    assert_eq!(identity_of_begin(&entry.begin), *identity);
                }
                RetainedMember::Refused(shape) => {
                    assert_eq!(shape.identity, *identity);
                    assert!(
                        adapter.refused.iter().any(|held| held.shape() == *shape),
                        "refused member held"
                    );
                }
            }
        }
    }
    adapter
        .retained_counts
        .iter()
        .map(|(identity, members)| (*identity, members.len()))
        .collect()
}

/// The pre-index per-claim scan: how many retained BEGINs one claim
/// names under the exact shape rules.
fn naive_retained_named(adapter: &JournalAdapter, claim: &AdmittedJournalClaim) -> usize {
    adapter
        .open
        .values()
        .filter(|entry| {
            entry.converted_ticket.is_none() && claim_names_shape(&shape_of_entry(entry), claim)
        })
        .count()
        + adapter
            .refused
            .iter()
            .filter(|entry| claim_names_shape(&entry.shape(), claim))
            .count()
}

/// Deterministic seeded RNG for differential fuzz (no new dependency).
/// Shared with the reservation-table differential test.
pub(crate) struct KeepupRng(u64);

impl KeepupRng {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub(crate) fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    pub(crate) fn below(&mut self, n: u64) -> u64 {
        assert!(n > 0, "nonempty range");
        self.next() % n
    }
}

#[test]
fn joint_keepup_claim_cost_is_independent_of_retained_count() {
    fn marginal_cost(retained: usize) -> usize {
        let mut scene = keepup_scene_with_retained(retained);
        keepup_attest_paired(&mut scene, 50);
        scene.adapter.reset_test_claim_costs_for_test();
        keepup_attest_paired(&mut scene, 1);
        let (calls, visits, prunes) = scene.adapter.test_claim_costs_for_test();
        assert_eq!(calls, 1, "one measured claim");
        assert_eq!(prunes, 0, "no prune below the claim cap");
        visits + 1
    }
    let low = marginal_cost(100);
    let high = marginal_cost(5_120);
    assert!(
        high < 4 * low,
        "per-claim scan cost must not grow with retained count: {high} vs {low}"
    );
}

#[test]
fn joint_keepup_no_prune_step_at_5120_while_keys_live() {
    let mut scene = keepup_scene_with_retained(5_120);
    scene.adapter.set_prune_oracle_for_test(true);
    keepup_attest_paired(&mut scene, 5_120);
    assert_eq!(scene.adapter.claim_counts, 5_120);
    scene.adapter.reset_test_claim_costs_for_test();
    for index in 0..10 {
        let admitted = keepup_admit_fresh(&mut scene, 100_001 + index);
        assert_eq!(
            scene.adapter.attest_key(&admitted),
            Err(AttestationRefusal::ClaimsExhausted)
        );
    }
    let (calls, _, prunes) = scene.adapter.test_claim_costs_for_test();
    assert_eq!(calls, 10, "ten measured cap-hit claims");
    assert_eq!(
        prunes, 0,
        "live keys must not pay a prune rebuild per refused claim"
    );
}

#[test]
fn joint_keepup_cap_boundary_twins_5119_5120_5121() {
    let mut scene = keepup_scene_with_retained(5_120);
    scene.adapter.set_prune_oracle_for_test(true);
    keepup_attest_paired(&mut scene, 5_119);
    assert_eq!(scene.adapter.claim_counts, 5_119);
    keepup_attest_paired(&mut scene, 1);
    assert_eq!(
        scene.adapter.claim_counts, 5_120,
        "the 5,120th claim still fits below the cap check"
    );
    for (step, n) in [5_121, 5_122].into_iter().enumerate() {
        let admitted = keepup_admit_fresh(&mut scene, 200_001 + step as u64);
        assert_eq!(
            scene.adapter.attest_key(&admitted),
            Err(AttestationRefusal::ClaimsExhausted),
            "claim {n} refuses at the cap"
        );
        assert_eq!(scene.adapter.claim_counts, 5_120);
    }
}

#[test]
fn joint_keepup_retained_index_matches_naive_scan() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    fn fuzz(limits: JournalLimits, seed: u64, ops: usize) {
        let mut scene = Scene::new_with_limits(image_default(), limits);
        scene.adapter.set_prune_oracle_for_test(true);
        let mut rng = KeepupRng::new(seed);
        let create = function_id("C_CreateObject");
        let sign = function_id("C_Sign");
        let mut fresh_thread = 100_001u64;
        let mut tracked: Vec<([u8; 224], u32)> = Vec::new();
        for _ in 0..ops {
            match rng.below(10) {
                0..=3 => {
                    let thread = 1 + rng.below(12);
                    let seq = 1 + rng.below(6);
                    let func = if rng.below(2) == 0 { create } else { sign };
                    let begin = begin_bytes(thread, seq, func, 0);
                    scene.ingest(&begin);
                    tracked.push((begin, func));
                }
                4 => {
                    if !tracked.is_empty() {
                        let at = rng.below(tracked.len() as u64) as usize;
                        let (begin, func) = &tracked[at];
                        // The END form must match the BEGIN's function:
                        // present tails validate against the function's
                        // descriptor row, absent tails validate for any.
                        let end = if *func == create {
                            end_bytes(begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 100)
                        } else {
                            end_bytes_absent(begin, 0, ENTRY_NS + 100)
                        };
                        scene.ingest(&end);
                    }
                }
                5 => {
                    let ghost = begin_bytes_shaped(
                        50_001 + rng.below(1_000),
                        1,
                        create,
                        0,
                        (700_000 + rng.next(), rng.next()),
                        SESSION,
                        0,
                        Event::default().capture,
                        None,
                        None,
                        FLAGS,
                    );
                    scene.ingest(&end_bytes_absent(&ghost, 0, ENTRY_NS + 100));
                }
                6 => {
                    if !tracked.is_empty() {
                        let at = rng.below(tracked.len() as u64) as usize;
                        scene.ingest_ordinary(ordinary_for(&tracked[at].0, 0));
                    }
                }
                7 => {
                    if scene.adapter.is_tainted((COOKIE, EXEC)) {
                        continue;
                    }
                    let cap = scene.adapter.limits.open_calls + scene.adapter.limits.refused_begins;
                    for _ in 0..1 + rng.below(3) {
                        scene.attest();
                    }
                    if scene.adapter.claim_counts + scene.pending_claims.len() <= cap {
                        scene.prepare_claims();
                    }
                }
                8 => {
                    let admitted = keepup_admit_fresh(&mut scene, fresh_thread);
                    fresh_thread += 1;
                    let floors = scene.adapter.physical_return_floors.clone();
                    let naive_named = naive_retained_named(
                        &scene.adapter,
                        &AdmittedJournalClaim {
                            admission: 0,
                            return_ns: 0,
                            returned: admitted
                                .journal_call_fingerprint()
                                .expect("fresh admission carries a fingerprint"),
                            rv: admitted.s1_facts().rv,
                        },
                    );
                    let cap = scene.adapter.limits.open_calls + scene.adapter.limits.refused_begins;
                    let at_cap = scene.adapter.claim_counts >= cap;
                    let dirty_before = scene.adapter.claims_prune_dirty;
                    let naive_drop: usize = scene
                        .adapter
                        .claims
                        .values()
                        .flat_map(|claimants| claimants.iter())
                        .filter(|(key, _)| !scene.adapter.key_is_live(**key))
                        .map(|(_, ordinals)| ordinals.len())
                        .sum();
                    let pre_count = scene.adapter.claim_counts;
                    scene.adapter.reset_test_claim_costs_for_test();
                    let result = scene.adapter.attest_key(&admitted);
                    // Both oracles apply whenever the claim check is
                    // actually reached (past key binding).
                    let reached = !matches!(
                        result,
                        Err(AttestationRefusal::ImageTainted
                            | AttestationRefusal::KeysExhausted
                            | AttestationRefusal::Stopped
                            | AttestationRefusal::ImageSealed)
                    );
                    if reached {
                        let fp = admitted
                            .journal_call_fingerprint()
                            .expect("fresh admission carries a fingerprint");
                        let expect_stale = floors
                            .get(&fp.pid_tgid)
                            .is_some_and(|floor| fp.entry_ns < *floor)
                            && naive_named != 1;
                        assert_eq!(
                            result == Err(AttestationRefusal::InvocationStale),
                            expect_stale,
                            "stale branch must match the naive retained count"
                        );
                    }
                    if reached && at_cap {
                        let (_, _, prunes) = scene.adapter.test_claim_costs_for_test();
                        assert_eq!(
                            prunes,
                            u64::from(dirty_before),
                            "prune runs exactly when dirty"
                        );
                        if !dirty_before {
                            assert_eq!(naive_drop, 0, "a skipped prune must drop nothing");
                        }
                        let dropped = if dirty_before { naive_drop } else { 0 };
                        assert_eq!(
                            scene.adapter.claim_counts,
                            pre_count - dropped + usize::from(result.is_ok()),
                            "prune drops exactly the dead-key claims"
                        );
                    }
                }
                _ => {
                    match rng.below(4) {
                        0 => {
                            let image = if rng.below(20) == 0 {
                                (COOKIE, EXEC)
                            } else {
                                (900_000 + rng.next(), rng.next())
                            };
                            // Cause incidental: this fuzz taints to stress
                            // census/prune paths, not a contradiction.
                            scene.adapter.taint_image(
                                image,
                                TaintCause::Contradiction(JournalContradiction::DuplicateBegin),
                            );
                        }
                        1 => {
                            scene.adapter.void_staged();
                        }
                        2 => {
                            if let Some((fp, key)) =
                                scene
                                    .adapter
                                    .claims
                                    .iter()
                                    .next()
                                    .and_then(|(fp, claimants)| {
                                        claimants.keys().next().map(|key| (*fp, *key))
                                    })
                            {
                                scene.adapter.consume_claim(&fp, key);
                            }
                        }
                        _ => {
                            // Flag-death plus an immediate below-cap
                            // push: simulates a seal-flag death (the
                            // push announces it via rule (b), exactly
                            // as a setter announcement would before
                            // any at-cap claim).
                            let cap = scene.adapter.limits.open_calls
                                + scene.adapter.limits.refused_begins;
                            if scene.adapter.claim_counts < cap
                                && !scene.adapter.is_tainted((COOKIE, EXEC))
                                && let Some(key) = scene.adapter.keys.keys().next().copied()
                            {
                                scene
                                    .adapter
                                    .keys
                                    .edit()
                                    .get_mut(&key)
                                    .expect("key held")
                                    .refused = true;
                                let admitted = keepup_admit_fresh(&mut scene, fresh_thread);
                                fresh_thread += 1;
                                scene
                                    .adapter
                                    .attest_key(&admitted)
                                    .expect("below-cap push announces the death");
                            }
                        }
                    }
                }
            }
            assert_eq!(
                indexed_retained_counts(&scene.adapter),
                naive_retained_counts(&scene.adapter),
                "index must match the naive scan after every op"
            );
        }
    }
    fuzz(JournalLimits::policy(), 0x1234_5678_9abc_def1, 600);
    fuzz(
        JournalLimits {
            open_calls: 4,
            thread_floors: 64,
            refused_begins: 4,
            domain_keys: 4,
            image_sightings: 4,
        },
        0xdead_beef_cafe_f00d,
        600,
    );
}

#[test]
fn joint_keepup_retained_index_exact_across_seals() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new(image_default());
    scene.adapter.set_prune_oracle_for_test(true);
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let bootstrap = scene.bootstrap(proof, 0);
    for round in 1..=4u64 {
        scene.attest();
        let begin = begin_bytes(1, round, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(
            &begin,
            OBJECT_ACTION_CREATE,
            0,
            ENTRY_NS + 50 + round,
        ));
        assert_eq!(
            indexed_retained_counts(&scene.adapter),
            naive_retained_counts(&scene.adapter)
        );
        let success = scene.seal(&bootstrap).expect("round seals");
        assert_eq!(success.prefix.settled().len(), 1);
        assert_eq!(
            indexed_retained_counts(&scene.adapter),
            naive_retained_counts(&scene.adapter)
        );
    }
}

/// A claim with the staged BEGIN's return words, read as a fresh
/// return of that exact entry, optionally with a different session.
fn keepup_claim_for_begin(begin: &ValidatedJournalBegin, session: u64) -> AdmittedJournalClaim {
    AdmittedJournalClaim {
        admission: 0,
        return_ns: 0,
        returned: CallFingerprint {
            image: (begin.image_cookie(), begin.image_exec()),
            function: begin.descriptor() - 1,
            pid_tgid: begin.pid_tgid(),
            entry_ns: begin.entry_ns(),
            slot: begin.slot(),
            session,
            mechanism: begin.entry_mechanism(),
            capture: begin.capture(),
            slot_id: begin.slot_id(),
            flags: begin.call_flags(),
            user_type: begin.user_type(),
        },
        rv: 0,
    }
}

/// The identity index narrows the scan but never replaces the
/// shape rules: a claim sharing a staged BEGIN's identity whose
/// returned session the producer could not have written is named
/// by no entry, open or refused, exactly as the per-claim scan
/// decides; the agreeing claim is named once.
#[test]
fn joint_keepup_retained_index_keeps_rewrite_rules() {
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 1,
            thread_floors: 64,
            refused_begins: 4,
            domain_keys: 4,
            image_sightings: 4,
        },
    );
    let create = function_id("C_CreateObject");
    let open = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&open), JournalDisposition::BeginAdmitted);
    let refused = begin_bytes(2, 1, create, 0);
    assert_eq!(
        scene.ingest(&refused),
        JournalDisposition::BeginRefusedCapacity
    );
    let open_begin = scene.adapter.open.values().next().expect("one open").begin;
    let refused_shape = scene.adapter.refused[0].shape();
    assert_eq!(
        indexed_retained_counts(&scene.adapter),
        naive_retained_counts(&scene.adapter)
    );
    let identity = identity_of_begin(&open_begin);
    let agreeing = keepup_claim_for_begin(&open_begin, open_begin.session_word());
    let foreign = keepup_claim_for_begin(&open_begin, open_begin.session_word() ^ 0x10);
    assert_eq!(naive_retained_named(&scene.adapter, &agreeing), 1);
    assert_eq!(scene.adapter.retained_named(&identity, &agreeing), 1);
    assert_eq!(naive_retained_named(&scene.adapter, &foreign), 0);
    assert_eq!(
        scene.adapter.retained_named(&identity, &foreign),
        0,
        "an identity match with a disagreeing session names nothing"
    );
    // The refused member obeys the same rules through its fixed shape.
    let mut refused_agreeing = agreeing;
    refused_agreeing.returned.pid_tgid = refused_shape.identity.pid_tgid;
    refused_agreeing.returned.entry_ns = refused_shape.identity.entry_ns;
    refused_agreeing.returned.session = refused_shape.entry.session;
    let mut refused_foreign = refused_agreeing;
    refused_foreign.returned.session ^= 0x10;
    let refused_identity = refused_shape.identity;
    assert_eq!(refused_agreeing.returned.identity(), refused_identity);
    assert_eq!(naive_retained_named(&scene.adapter, &refused_agreeing), 1);
    assert_eq!(
        scene
            .adapter
            .retained_named(&refused_identity, &refused_agreeing),
        1
    );
    assert_eq!(naive_retained_named(&scene.adapter, &refused_foreign), 0);
    assert_eq!(
        scene
            .adapter
            .retained_named(&refused_identity, &refused_foreign),
        0
    );
}

/// Census drift never panics a release observer: a lost member marks
/// the census, and the next claim read rebuilds it from the staged
/// entries and answers exactly. (Debug builds stop at the removal;
/// this twin poses the drifted state directly.)
#[test]
fn joint_keepup_retained_census_drift_rebuilds_exactly() {
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let staged = scene.adapter.open.values().next().expect("one open").begin;
    let identity = identity_of_begin(&staged);
    let claim = keepup_claim_for_begin(&staged, staged.session_word());
    // Drift: the census lost the member, as a missed update would.
    scene.adapter.retained_counts.clear();
    scene.adapter.retained_census_drift = true;
    assert_eq!(scene.adapter.retained_named(&identity, &claim), 1);
    assert!(!scene.adapter.retained_census_drift, "the read rebuilt it");
    assert_eq!(
        indexed_retained_counts(&scene.adapter),
        naive_retained_counts(&scene.adapter)
    );
}

/// Debug builds stop at a census removal that finds no member.
#[test]
#[should_panic(expected = "retained census drift")]
fn joint_keepup_retained_census_drift_stops_debug_builds() {
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let (native, staged) = scene
        .adapter
        .open
        .iter()
        .map(|(native, entry)| (*native, entry.begin))
        .next()
        .expect("one open");
    scene.adapter.retained_counts.clear();
    scene
        .adapter
        .retained_member_dec(identity_of_begin(&staged), RetainedMember::Open(native));
}

#[test]
fn joint_keepup_prune_drops_only_dead_keys_and_makes_room() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 4,
            thread_floors: 64,
            refused_begins: 4,
            domain_keys: 4,
            image_sightings: 8,
        },
    );
    scene.adapter.set_prune_oracle_for_test(true);
    let create = function_id("C_CreateObject");
    let other_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let mut other = AttestationFixture::new(other_image);
    // Four A-begins fill the open table; four B-begins take the
    // refused shelf.
    for thread in 1..=4u64 {
        let begin = begin_bytes(thread, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    }
    let mut b_begins = Vec::new();
    for thread in 5..=8u64 {
        let begin = begin_bytes_image(thread, 1, create, 0, (COOKIE + 1, EXEC));
        assert_eq!(
            scene.ingest(&begin),
            JournalDisposition::BeginRefusedCapacity
        );
        b_begins.push(begin);
    }
    // Four claims per key fill the store exactly.
    keepup_attest_paired(&mut scene, 4);
    for begin in &b_begins {
        scene.admit_other_end(
            &mut other,
            "C_CreateObject",
            &end_bytes(begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50),
        );
    }
    assert_eq!(scene.adapter.claim_counts, 8);
    assert!(!scene.adapter.claims_prune_dirty);
    let key_a = scene.attest().key;
    // Killing B's image (a real setter) dirties the prune without
    // touching A's live claims. Cause incidental to the control.
    scene.adapter.taint_image(
        (COOKIE + 1, EXEC),
        TaintCause::Contradiction(JournalContradiction::DuplicateBegin),
    );
    assert!(scene.adapter.claims_prune_dirty);
    assert_eq!(scene.adapter.claim_counts, 8);
    assert_eq!(
        indexed_retained_counts(&scene.adapter),
        naive_retained_counts(&scene.adapter)
    );
    // The next at-cap claim prunes exactly B's dead claims, makes
    // room, and succeeds.
    scene.adapter.reset_test_claim_costs_for_test();
    let admitted = keepup_admit_fresh(&mut scene, 100_001);
    scene
        .adapter
        .attest_key(&admitted)
        .expect("room after prune");
    let (_, _, prunes) = scene.adapter.test_claim_costs_for_test();
    assert_eq!(prunes, 1);
    assert_eq!(scene.adapter.claim_counts, 5);
    assert!(!scene.adapter.claims_prune_dirty);
    for claimants in scene.adapter.claims.values() {
        for key in claimants.keys() {
            assert_eq!(*key, key_a, "only A's live claims survive");
        }
    }
}

#[test]
fn joint_keepup_prune_flag_announced_by_later_push() {
    // A flag-death the setter did not announce (simulated by a direct
    // write): the next below-cap push for the dead key announces it
    // via rule (b), so the following at-cap claim still prunes.
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 4,
            thread_floors: 64,
            refused_begins: 4,
            domain_keys: 4,
            image_sightings: 8,
        },
    );
    scene.adapter.set_prune_oracle_for_test(true);
    let create = function_id("C_CreateObject");
    for thread in 1..=8u64 {
        let begin = begin_bytes(thread, 1, create, 0);
        let expected = if thread <= 4 {
            JournalDisposition::BeginAdmitted
        } else {
            JournalDisposition::BeginRefusedCapacity
        };
        assert_eq!(scene.ingest(&begin), expected);
    }
    keepup_attest_paired(&mut scene, 8);
    assert_eq!(scene.adapter.claim_counts, 8);
    assert!(!scene.adapter.claims_prune_dirty);
    let key = *scene.adapter.keys.keys().next().expect("one key");
    scene
        .adapter
        .keys
        .edit()
        .get_mut(&key)
        .expect("key held")
        .refused = true;
    assert!(!scene.adapter.claims_prune_dirty);
    // Make room and push for the dead key: rule (b) announces it.
    let (fp, _) = scene
        .adapter
        .claims
        .iter()
        .next()
        .and_then(|(fp, claimants)| claimants.keys().next().map(|_| *fp))
        .map(|fp| (fp, key))
        .expect("claims filed");
    scene.adapter.consume_claim(&fp, key);
    assert_eq!(scene.adapter.claim_counts, 7);
    let admitted = keepup_admit_fresh(&mut scene, 100_001);
    scene
        .adapter
        .attest_key(&admitted)
        .expect("below-cap push succeeds");
    assert!(scene.adapter.claims_prune_dirty);
    // The at-cap claim prunes all eight dead claims and succeeds.
    // Rule (b) re-announces: the surviving claim is pruneable too.
    scene.adapter.reset_test_claim_costs_for_test();
    let admitted = keepup_admit_fresh(&mut scene, 100_002);
    scene
        .adapter
        .attest_key(&admitted)
        .expect("room after prune");
    let (_, _, prunes) = scene.adapter.test_claim_costs_for_test();
    assert_eq!(prunes, 1);
    assert_eq!(scene.adapter.claim_counts, 1);
    assert!(scene.adapter.claims_prune_dirty);
    // Fill again: the next at-cap claim prunes once more.
    for thread in 100_003..100_010u64 {
        let admitted = keepup_admit_fresh(&mut scene, thread);
        scene
            .adapter
            .attest_key(&admitted)
            .expect("below-cap push succeeds");
    }
    assert_eq!(scene.adapter.claim_counts, 8);
    scene.adapter.reset_test_claim_costs_for_test();
    let admitted = keepup_admit_fresh(&mut scene, 100_010);
    scene
        .adapter
        .attest_key(&admitted)
        .expect("room after second prune");
    let (_, _, prunes) = scene.adapter.test_claim_costs_for_test();
    assert_eq!(prunes, 1);
    assert_eq!(scene.adapter.claim_counts, 1);
}

#[test]
fn joint_keepup_lost_begin_claims_cleared_by_loss_void() {
    // A claim whose BEGIN never arrives (ring loss) is never
    // consumed, but it cannot pile up across seals: clean seals
    // leave the orphan count flat, and the collection that
    // observes the loss voids staged state including every claim.
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    const PAIRED: usize = 64;
    const ORPHANS: usize = 32;
    for thread in 1..=PAIRED as u64 {
        let begin = begin_bytes(thread, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    }
    let proof = scene.attest_calls(PAIRED);
    scene.prepare_claims();
    for thread in 0..ORPHANS as u64 {
        let admitted = keepup_admit_fresh(&mut scene, 100_001 + thread);
        scene
            .adapter
            .attest_key(&admitted)
            .expect("orphan claim files");
    }
    assert_eq!(scene.adapter.claim_counts, PAIRED + ORPHANS);
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("clean seal succeeds");
    assert_eq!(
        scene.adapter.claim_counts, ORPHANS,
        "paired claims convert; orphans persist across a clean seal"
    );
    // A second clean generation converts without touching orphans:
    // no growth without new loss.
    for thread in (PAIRED + 1) as u64..=(2 * PAIRED) as u64 {
        let begin = begin_bytes(thread, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    }
    for _ in 0..PAIRED {
        scene.attest();
    }
    scene.prepare_claims();
    assert_eq!(scene.adapter.claim_counts, PAIRED + ORPHANS);
    scene.seal(&bootstrap).expect("second clean seal succeeds");
    assert_eq!(
        scene.adapter.claim_counts, ORPHANS,
        "orphan count stays flat across clean seals"
    );
    // The collection that observes the ring loss voids everything
    // staged, orphans included.
    scene.bind_session_drain();
    let begin = begin_bytes(2 * PAIRED as u64 + 1, 1, create, 0);
    let mut script = BusyScript::new(vec![begin.to_vec()]);
    script.discard_bump = Some((1, ORPHANS as u64));
    let mut drain = crate::events::EventDrain::over_test_domain(script, 7);
    let fault = ScriptedFaultCell::steady(7);
    let collection = scene.adapter.collect_from_drain(
        &mut drain,
        &scene.descriptors,
        None,
        &fault,
        scene.fixture.h0_allocated_below(),
    );
    assert_eq!(collection.discarded_delta, ORPHANS as u64);
    let failure = scene
        .seal_collected(&bootstrap, &collection)
        .expect_err("observed loss voids the seal");
    assert_eq!(failure.gap, JournalGap::Discarded);
    assert_eq!(
        scene.adapter.claim_counts, 0,
        "the loss void disposes every claim, orphans included"
    );
    assert!(
        scene.adapter.claims.is_empty(),
        "no orphan fingerprint survives the void"
    );
}

#[test]
fn joint_keepup_sync_return_lost_abandon_consumes_its_claim() {
    // A sync-return-result-lost abandonment loses the outcome, not
    // the BEGIN: the begin still converts under its claim, so no
    // orphan is left behind.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    scene.ingest_ordinary(ordinary_for(&begin, 0));
    // The fence sits strictly above the corroborated bound, so the
    // frontier must cover it: one pad record.
    let mut pad = ordinary_for(&begin, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    scene.prepare_claims();
    assert_eq!(scene.adapter.claim_counts, 1);
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("corroborated bound seals");
    assert!(success.prefix.settled().iter().any(|call| call.abandoned));
    assert_eq!(
        scene.adapter.claim_counts, 0,
        "the abandoned call's claim converted with its begin"
    );
}

#[test]
fn joint_keepup_seal_validation_census_is_linear_in_retained() {
    // The live-feed seal attributes every converting call: with a
    // full open table the paid seal scan visits each retained entry
    // and each identity once, not once per candidate, and its
    // prepaid conversion is linear in the table.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    const OPENS: usize = 1_024;
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    for thread in 1..=OPENS as u64 {
        let begin = begin_bytes(thread, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    }
    let proof = scene.attest_calls(OPENS);
    scene.prepare_claims();
    assert_eq!(scene.adapter.claim_counts, OPENS);
    let bootstrap = scene.bootstrap(proof, 0);
    scene.adapter.reset_test_claim_costs_for_test();
    let bound = scene.adapter.seal_charge_bound_for_test((COOKIE, EXEC));
    let visits = scene.adapter.barrier_row_visits_for_test();
    let units = scene.adapter.seal_scan_units_for_test();
    let success = scene.seal(&bootstrap).expect("full table seals");
    assert_eq!(success.prefix.settled().len(), OPENS);
    assert_eq!(
        scene.adapter.barrier_row_visits_for_test() - visits,
        OPENS,
        "one scan visit per retained entry, not per candidate"
    );
    let units = scene.adapter.seal_scan_units_for_test() - units;
    assert!(
        units >= 2 * OPENS && units <= bound,
        "rows + identities + linear prepay: {units} within {bound}"
    );
}

/// The whole reservation `seal_next_bounded` takes from the semantic
/// pool before a seal: the retained result bound plus the replay
/// steps and the temporary call locator.
fn keepup_seal_reservation(scene: &Scene) -> usize {
    let bounds = super::seal_replay::ReplayBounds::sample(&scene.adapter, &scene.model)
        .expect("replay bounds");
    super::joint_audit::result_storage_bound(&scene.adapter, &scene.model)
        .and_then(|bytes| bytes.checked_add(bounds.retained_bytes()?))
        .and_then(|bytes| bytes.checked_add(bounds.temporary_bytes()?))
        .expect("bounded reservation")
}

#[test]
fn joint_keepup_seal_reservation_fits_the_pool_at_the_retained_cap() {
    use crate::semantics_edge::resources::{SEMANTIC_RESOURCE_LIMIT, SEMANTIC_TRANSITION_SCRATCH};
    // The pool keeps its permanent transition scratch charge; the
    // seal must fit beside it and beside the retained calls' own
    // charges, so it may take at most half of what remains.
    let budget = (SEMANTIC_RESOURCE_LIMIT - SEMANTIC_TRANSITION_SCRATCH) / 2;
    let small = keepup_seal_reservation(&keepup_scene_with_retained(16));
    assert!(
        small <= budget,
        "16 retained calls reserve {small} > {budget}"
    );
    // Grows linearly: doubling the retained calls at most doubles
    // the reservation (a quadratic bound quadruples it).
    let half = keepup_seal_reservation(&keepup_scene_with_retained(2_560));
    let full = keepup_seal_reservation(&keepup_scene_with_retained(5_120));
    assert!(
        full <= half.checked_mul(2).unwrap(),
        "2,560 -> 5,120 retained calls: {half} -> {full} bytes"
    );
    // 5,120 (full open table plus full refused shelf) is the most a
    // seal can ever retain: a 10k calls/s feed that falls behind
    // reaches it, and the seal still fits the pool.
    assert!(
        full <= budget,
        "5,120 retained calls reserve {full} bytes > {budget}"
    );
}

#[test]
fn joint_keepup_seal_result_stays_within_its_linear_bound_under_broad_retirement() {
    use super::joint_audit::{outcome_storage, result_storage_bound};
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_CREATE, OBJECT_ACTION_DESTROY};
    // Broad retirement under a long run of failing destroys: every
    // created view is live when the first ambiguous destroy from
    // another session retires every alias and ends every compatible
    // session (the device-loss path). The later destroys find nothing
    // live and emit nothing more; the bound charges once per object,
    // not once per call.
    const CREATES: u64 = 256;
    const DESTROYS: u64 = 768;
    const OTHER: u64 = SESSION ^ 0x0101;
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let destroy = function_id("C_DestroyObject");
    for thread in 1..=CREATES {
        let begin = begin_bytes(thread, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        let end = end_bytes_result(
            &begin,
            OBJECT_ACTION_CREATE,
            0,
            ENTRY_NS + 50,
            0x7000 + thread,
        );
        assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    }
    let mut proof = scene.attest_calls(CREATES as usize);
    for thread in CREATES + 1..=CREATES + DESTROYS {
        let mut begin = begin_bytes(thread, 1, destroy, 0);
        put_u64(&mut begin, 80, OTHER);
        put_u64(&mut begin, 88, 0x9000 + thread);
        begin[126] = 1;
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        let end = end_bytes(
            &begin,
            OBJECT_ACTION_DESTROY,
            pkcs11_types::CkRv::DEVICE_ERROR.0,
            ENTRY_NS + 60,
        );
        assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
        proof = scene.attest_session_function(OTHER, "C_DestroyObject");
    }
    scene.prepare_claims();
    let bootstrap = scene.bootstrap(proof, 0);
    let bound = result_storage_bound(&scene.adapter, &scene.model).expect("bound");
    let categories = super::joint_audit::SealEffectBound::sample(&scene.adapter, &scene.model)
        .expect("category bound");
    let success = scene.seal(&bootstrap).expect("broad scene seals");
    assert_effects_within(categories, &success.effects.effects);
    assert_eq!(
        success.prefix.settled().len(),
        (CREATES + DESTROYS) as usize
    );
    let count = |want: fn(&ObjectEffect) -> bool| {
        success.effects.effects.iter().filter(|e| want(e)).count()
    };
    let created = count(|e| matches!(e, ObjectEffect::Created { .. }));
    let retired = count(|e| matches!(e, ObjectEffect::Retired { .. }));
    assert_eq!(created, CREATES as usize, "every create mints a view");
    assert_eq!(
        retired, CREATES as usize,
        "broad retirement reaches every view, once"
    );
    let actual = outcome_storage(&Ok(success)).expect("sized outcome");
    assert!(actual <= bound, "actual {actual} > bound {bound}");
}

/// Effects of one seal outcome, per [`SealEffectBound`] category.
#[derive(Debug, Default)]
struct SealEffectCounts {
    lifetime_ends: usize,
    downgrades: usize,
    session_ends: usize,
    invalidations: usize,
    direct: usize,
}

fn seal_effect_counts(effects: &[ObjectEffect]) -> SealEffectCounts {
    let mut counts = SealEffectCounts::default();
    for effect in effects {
        match effect {
            ObjectEffect::Retired { .. }
            | ObjectEffect::AccessEnded { .. }
            | ObjectEffect::Destroyed { .. } => counts.lifetime_ends += 1,
            ObjectEffect::Downgraded { .. } => counts.downgrades += 1,
            ObjectEffect::SessionEnded { .. } => counts.session_ends += 1,
            ObjectEffect::MetadataInvalidated { .. } => counts.invalidations += 1,
            _ => counts.direct += 1,
        }
    }
    counts
}

/// Every category of an applied seal's effects stays within its own
/// bound, and the total within the retained count bound.
fn assert_effects_within(
    bound: super::joint_audit::SealEffectBound,
    effects: &[ObjectEffect],
) -> SealEffectCounts {
    let counts = seal_effect_counts(effects);
    assert!(
        counts.lifetime_ends <= bound.lifetime_ends,
        "lifetime ends {counts:?} > {bound:?}"
    );
    assert!(
        counts.downgrades <= bound.downgrades,
        "downgrades {counts:?} > {bound:?}"
    );
    assert!(
        counts.session_ends <= bound.session_ends,
        "session ends {counts:?} > {bound:?}"
    );
    assert!(
        counts.invalidations <= bound.invalidations,
        "invalidations {counts:?} > {bound:?}"
    );
    assert!(
        counts.direct <= bound.direct,
        "direct {counts:?} > {bound:?}"
    );
    assert!(
        effects.len() <= bound.total().expect("bounded total"),
        "{} effects > {bound:?}",
        effects.len()
    );
    counts
}

const POPULATED_KEY_BASE: u64 = 0x7000;

/// Ingest `views` creates (one per thread, distinct result handles)
/// in the scene's session and attest them.
fn populate_created_views(scene: &mut Scene, views: u64) -> JournalDomainProof {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let create = function_id("C_CreateObject");
    for thread in 1..=views {
        let begin = begin_bytes(thread, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        let end = end_bytes_result(
            &begin,
            OBJECT_ACTION_CREATE,
            0,
            ENTRY_NS + 50,
            POPULATED_KEY_BASE + thread,
        );
        assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    }
    scene.attest_calls(views as usize)
}

/// One establishing C_GetAttributeValue on `handle` from `session`.
fn ingest_establishing_get(
    scene: &mut Scene,
    thread: u64,
    sequence: u64,
    session: u64,
    handle: u64,
) {
    let getattr = function_id("C_GetAttributeValue");
    let begin = begin_bytes_shaped(
        thread,
        sequence,
        getattr,
        0,
        (COOKIE, EXEC),
        session,
        0,
        capture::MECHANISM_NONE | capture::OUTPUT_NULL,
        Some((handle, 1)),
        None,
        FLAGS,
    );
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let end = end_bytes_getattr(
        &begin,
        0,
        ENTRY_NS + 55,
        &[(1, 1, 3), (2, 1, 0), (5, 1, 2048)],
    );
    assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    scene.attest_session_function(session, "C_GetAttributeValue");
}

/// One call on `handle` from `session` with an explicit action and rv.
#[allow(clippy::too_many_arguments)] // Fixture shaper: every record word explicit.
fn ingest_handle_call(
    scene: &mut Scene,
    thread: u64,
    sequence: u64,
    name: &str,
    action: u8,
    session: u64,
    handle: u64,
    rv: u64,
) {
    let mut begin = begin_bytes(thread, sequence, function_id(name), 0);
    put_u64(&mut begin, 80, session);
    put_u64(&mut begin, 88, handle);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let end = end_bytes(&begin, action, rv, ENTRY_NS + 60);
    assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    scene.attest_session_function(session, name);
}

#[test]
fn joint_keepup_seal_effects_stay_within_their_categories_on_a_populated_model() {
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_GET, OBJECT_ACTION_SET};
    // A large existing model and a tiny seal: every broad category
    // fires once per existing record. Seal 1 creates N views and
    // establishes their metadata; seal 2 is two calls. A successful
    // cross-session C_SetAttributeValue invalidates every compatible
    // view, then CKR_CRYPTOKI_NOT_INITIALIZED downgrades, retires and
    // ends everything. The count is about 3N + sessions, so the
    // per-object broad terms are required: two calls alone allow
    // only a few hundred effects.
    const VIEWS: u64 = 512;
    const OTHER: u64 = SESSION ^ 0x0101;
    let mut scene = Scene::new(image_default());
    let proof = populate_created_views(&mut scene, VIEWS);
    let bootstrap = scene.bootstrap(proof, 0);
    let bound =
        super::joint_audit::SealEffectBound::sample(&scene.adapter, &scene.model).expect("bound");
    let created = scene.seal(&bootstrap).expect("creates seal");
    assert_effects_within(bound, &created.effects.effects);
    for thread in 1..=VIEWS {
        ingest_establishing_get(&mut scene, thread, 2, SESSION, POPULATED_KEY_BASE + thread);
    }
    let bound =
        super::joint_audit::SealEffectBound::sample(&scene.adapter, &scene.model).expect("bound");
    let established = scene.seal(&bootstrap).expect("reads seal");
    let counts = assert_effects_within(bound, &established.effects.effects);
    assert!(
        counts.direct >= VIEWS as usize,
        "every read establishes: {counts:?}"
    );
    let objects_before = scene.model.audit_loss_record_counts().0;
    assert_eq!(objects_before, VIEWS as usize, "one view per create");
    let thread = VIEWS + 1;
    ingest_handle_call(
        &mut scene,
        thread,
        1,
        "C_SetAttributeValue",
        OBJECT_ACTION_SET,
        OTHER,
        POPULATED_KEY_BASE + 1,
        0,
    );
    ingest_handle_call(
        &mut scene,
        thread + 1,
        1,
        "C_GetAttributeValue",
        OBJECT_ACTION_GET,
        SESSION,
        POPULATED_KEY_BASE + 2,
        pkcs11_types::CkRv::CRYPTOKI_NOT_INITIALIZED.0,
    );
    scene.prepare_claims();
    let bound =
        super::joint_audit::SealEffectBound::sample(&scene.adapter, &scene.model).expect("bound");
    let effects = match scene.seal(&bootstrap) {
        Ok(success) => success.effects.effects,
        Err(failure) => failure.effects.effects,
    };
    let counts = assert_effects_within(bound, &effects);
    eprintln!(
        "populated seal: {} effects {counts:?} bound {bound:?} total {:?}",
        effects.len(),
        bound.total()
    );
    let views = VIEWS as usize;
    assert!(
        counts.invalidations >= views,
        "the cross-session write invalidates every view: {counts:?}"
    );
    assert!(
        counts.downgrades >= views && counts.lifetime_ends >= views,
        "the finalize-class return downgrades and retires every view: {counts:?}"
    );
    assert!(counts.session_ends >= 1, "{counts:?}");
    assert!(
        effects.len() >= 3 * views,
        "about 3N effects: {}",
        effects.len()
    );
}

#[test]
fn joint_keepup_seal_metadata_rearm_stays_within_the_input_term() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_SET;
    // One view, its metadata re-armed and invalidated again and again
    // inside one seal: reads establish it, cross-session writes
    // invalidate it. Each invalidation after the first needs its own
    // establishing input, so they stay within one per object plus
    // one per input handle.
    const ROUNDS: u64 = 64;
    const OTHER: u64 = SESSION ^ 0x0101;
    let mut scene = Scene::new(image_default());
    let proof = populate_created_views(&mut scene, 1);
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("create seals");
    let handle = POPULATED_KEY_BASE + 1;
    for round in 0..ROUNDS {
        ingest_establishing_get(&mut scene, 2, 2 * round + 1, SESSION, handle);
        ingest_handle_call(
            &mut scene,
            3,
            2 * round + 1,
            "C_SetAttributeValue",
            OBJECT_ACTION_SET,
            OTHER,
            handle,
            0,
        );
    }
    scene.prepare_claims();
    let bound =
        super::joint_audit::SealEffectBound::sample(&scene.adapter, &scene.model).expect("bound");
    let success = scene.seal(&bootstrap).expect("re-arm history seals");
    let counts = assert_effects_within(bound, &success.effects.effects);
    eprintln!("re-arm seal: {counts:?} bound {bound:?}");
    assert!(
        counts.invalidations >= ROUNDS as usize,
        "every read re-arms one invalidation: {counts:?}"
    );
}

#[test]
fn joint_keepup_seal_promoted_creations_count_their_result_term() {
    use crate::semantics_objects::{MAX_INPUT_HANDLES, MAX_RESULT_HANDLES};
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_CREATE, OBJECT_ACTION_SET};
    // R2 promotion arms in-seal creations: a view created during
    // the seal carries established facts without any `establish`,
    // so a later cross-session write in the same seal
    // invalidates it. The invalidation bound counts those
    // promotions explicitly: one per existing object, one per
    // input handle (`establish` re-arms) and one per result
    // handle (creation promotions).
    const CREATES: u64 = 4;
    const OTHER: u64 = SESSION ^ 0x0101;
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    for thread in 1..=CREATES {
        let mut begin = begin_bytes(thread, 1, create, 0);
        // Requested pair 0: class/private, RSA, 2048 — all
        // promote to established on the OK return.
        let cells = [(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)];
        for (index, (kind, status, value)) in cells.iter().enumerate() {
            let base = 128 + index * 4;
            begin[base] = *kind;
            begin[base + 1] = *status;
            begin[base + 2..base + 4].copy_from_slice(&value.to_le_bytes());
        }
        begin[160] = cells.len() as u8;
        begin[161] = 1;
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        let end = end_bytes_result(
            &begin,
            OBJECT_ACTION_CREATE,
            0,
            ENTRY_NS + 50,
            POPULATED_KEY_BASE + thread,
        );
        assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    }
    let _ = scene.attest_calls(CREATES as usize);
    let mut begin = begin_bytes(CREATES + 1, 1, function_id("C_SetAttributeValue"), 0);
    put_u64(&mut begin, 80, OTHER);
    put_u64(&mut begin, 88, POPULATED_KEY_BASE + 1);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let end = end_bytes(&begin, OBJECT_ACTION_SET, 0, ENTRY_NS + 60);
    assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    let proof = scene.attest_session_function(OTHER, "C_SetAttributeValue");
    scene.prepare_claims();
    let bootstrap = scene.bootstrap(proof, 0);
    let calls = scene.adapter.open.len();
    let (objects, _) = scene.model.audit_loss_record_counts();
    let bound =
        super::joint_audit::SealEffectBound::sample(&scene.adapter, &scene.model).expect("bound");
    assert_eq!(objects, 0, "no view exists before the seal");
    assert_eq!(
        bound.invalidations,
        objects + calls * MAX_INPUT_HANDLES + calls * MAX_RESULT_HANDLES,
        "promoted creations count their result term"
    );
    let bytes =
        super::joint_audit::result_storage_bound(&scene.adapter, &scene.model).expect("byte bound");
    let success = scene.seal(&bootstrap).expect("creations seal");
    let counts = assert_effects_within(bound, &success.effects.effects);
    eprintln!("promotion seal: {counts:?}");
    assert_eq!(
        counts.invalidations, CREATES as usize,
        "the cross-session write invalidates every promoted view: {counts:?}"
    );
    let actual = super::joint_audit::outcome_storage(&Ok(success)).expect("sized outcome");
    assert!(actual <= bytes, "actual {actual} > bound {bytes}");
}

#[test]
fn joint_keepup_seal_reservation_fits_the_pool_on_a_populated_model() {
    use crate::semantics_edge::resources::{SEMANTIC_RESOURCE_LIMIT, SEMANTIC_TRANSITION_SCRATCH};
    // The model is shared by every application of one capture and
    // prunes lazily, so long runs carry many existing records into
    // every seal. With the full retained call cap (open table plus
    // refused shelf) over a populated model, the seal still fits.
    let budget = (SEMANTIC_RESOURCE_LIMIT - SEMANTIC_TRANSITION_SCRATCH) / 2;
    let mut scene = Scene::new(image_default());
    let proof = populate_created_views(&mut scene, 1_024);
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("creates seal");
    let populated = keepup_seal_reservation(&scene);
    let (objects, _) = scene.model.audit_loss_record_counts();
    assert_eq!(objects, 1_024);
    assert!(
        populated <= budget,
        "1,024 existing views reserve {populated} > {budget}"
    );
    let full = keepup_seal_reservation(&keepup_scene_with_retained(5_120));
    // Existing records cost a fixed few hundred bytes each: the
    // largest model (65,536 views, 16,384 sessions) beside the full
    // retained cap still fits.
    let per_view = populated
        .checked_sub(keepup_seal_reservation(&Scene::new(image_default())))
        .expect("populated reserves more")
        / 1_024;
    let worst = full + per_view * 65_536 + per_view * 16_384;
    assert!(
        worst <= budget,
        "full calls {full} + capped model at {per_view} B/record = {worst} > {budget}"
    );
}

#[test]
fn joint_keepup_live_feed_claim_cost_flat_while_converting() {
    // The live feed churns: begins convert under their claims
    // while new claims arrive. The marginal claim stays at one
    // index probe, the census stays exact across conversion, and
    // every claim is consumed.
    const ROUNDS: usize = 8;
    const BATCH: usize = 64;
    let mut scene = Scene::new(image_default());
    scene.adapter.set_prune_oracle_for_test(true);
    let create = function_id("C_CreateObject");
    let mut bootstrap = None;
    for round in 0..ROUNDS {
        for member in 0..BATCH {
            let thread = (round * BATCH + member) as u64 + 1;
            let begin = begin_bytes(thread, 1, create, 0);
            assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        }
        let mut proof = None;
        for _ in 0..BATCH {
            proof = Some(scene.attest());
        }
        if bootstrap.is_none() {
            bootstrap = Some(scene.bootstrap(proof.expect("round attests"), 0));
        }
        if round == ROUNDS - 1 {
            scene.adapter.reset_test_claim_costs_for_test();
        }
        scene.prepare_claims();
        if round == ROUNDS - 1 {
            let (calls, visits, prunes) = scene.adapter.test_claim_costs_for_test();
            assert_eq!(calls, BATCH as u64, "one measured claim per call");
            assert_eq!(visits, BATCH, "one index probe per claim");
            assert_eq!(prunes, 0, "no prune below the claim cap");
        }
        assert_eq!(
            indexed_retained_counts(&scene.adapter),
            naive_retained_counts(&scene.adapter)
        );
        let success = scene
            .seal(bootstrap.as_ref().expect("round zero bootstraps"))
            .expect("round seals");
        assert_eq!(success.prefix.settled().len(), BATCH);
        assert_eq!(
            indexed_retained_counts(&scene.adapter),
            naive_retained_counts(&scene.adapter)
        );
    }
    assert_eq!(
        scene.adapter.claim_counts, 0,
        "the live feed consumes every claim"
    );
}

#[test]
fn joint_keepup_phase_trace_records_claim_samples() {
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    for thread in 1..=3u64 {
        scene.ingest(&begin_bytes(thread, 1, create, 0));
    }
    keepup_attest_paired(&mut scene, 1);
    assert!(
        scene.adapter.take_phase_trace_for_test().is_empty(),
        "tracing stays off by default"
    );
    scene.adapter.set_phase_trace_for_test(true);
    keepup_attest_paired(&mut scene, 1);
    keepup_attest_paired(&mut scene, 1);
    let trace = scene.adapter.take_phase_trace_for_test();
    assert_eq!(trace.len(), 2, "one sample per claim");
    assert!(
        trace.iter().all(|s| s.phase == TestCostPhase::Claim),
        "claims record claim samples"
    );
    let durations: Vec<u64> = trace.iter().map(|s| s.duration_ns).collect();
    assert_eq!(durations.len(), 2, "one duration per sample");
    assert!(
        scene.adapter.take_phase_trace_for_test().is_empty(),
        "taking drains the trace"
    );
}

#[test]
fn object_journal_session_exec_birth_observes_genuine_producers() {
    // C1: Session-owned exec-marker birth end to end with zero
    // scripted birth constructors. Observation pulls the genuine
    // producers (a natively published READY marker naming the
    // admitted exec, a real admission control row, live held
    // custody, the sealed successful attachment, the admitted
    // image); the issued grant attests; a FRESH publisher run at
    // seal re-observes and converts.
    use crate::attach::observe_exec_birth;
    use p11scope_ebpf_common::journal_marker::ready_word;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let publisher = NativePublisher::build();
    let mut scene = Scene::new(image_default());
    let paired_begin = begin_bytes(1, 1, function_id("C_CreateObject"), 0);
    let paired_end = end_bytes(&paired_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    let JournalRecord::End(paired_end) =
        decode_journal_record(&paired_end, &scene.descriptors).unwrap()
    else {
        panic!("paired END")
    };
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", paired_end.payload_base().event);
    let proof = scene.adapter.attest_key(&admitted).expect("key attests");
    let (row, control, wins) = publisher.publish_stamped(&["0", "1"], scene.closure_generation());
    assert_eq!(wins, 1, "one real admission wins");
    let mut rows = NativeBirthRows { row, control };
    let (token, evidence) = observe_exec_birth(
        &mut rows,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    )
    .expect("genuine producers observe");
    assert_eq!(evidence.image(), (COOKIE, EXEC));
    assert_eq!(evidence.marker_word(), ready_word(EXEC));
    assert_eq!(evidence.admission_failed(), 0);
    assert_eq!(evidence.attach_generation(), scene.closure_generation());
    assert_eq!(
        evidence.custody(),
        scene.fixture.binding().pin().start_time().unwrap()
    );
    let grant = SessionBirthGrant::issue_for_native_row_test(
        &token,
        proof,
        BirthKind::ExecMarker,
        0,
        scene.closure_generation(),
        evidence,
    );
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    let birth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("observed grant attests");
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    // Fresh native bytes at seal: a second publisher run, pulled
    // through a new reader — never the first run's words.
    let (fresh_row, fresh_control, _) =
        publisher.publish_stamped(&["0", "1"], scene.closure_generation());
    let mut fresh_rows = NativeBirthRows {
        row: fresh_row,
        control: fresh_control,
    };
    let (_, fresh) = observe_exec_birth(
        &mut fresh_rows,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    )
    .expect("fresh words re-observe");
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    scene
        .seal_explicit(&audit, &birth, frontier, fresh)
        .expect("observed birth seals");
}

#[test]
fn object_journal_session_exec_birth_checks_generation() {
    // C1a(a): the exec witness requires READY plus matching
    // image/generation: the observed row's exec_attach_gen must
    // equal the sealed closure's minted generation, and the
    // evidence carries the observed word. Sweep native generations
    // under the fixed sealed closure: every non-equal value
    // refuses, only the equal one observes.
    use crate::attach::{BirthObservationRefusal, observe_exec_birth};

    let publisher = NativePublisher::build();
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    scene.adapter.attest_key(&admitted).expect("key attests");
    let closure = scene.closure_generation();
    let mut sweep = vec![0u64, 1, 99, closure, closure.wrapping_add(1)];
    sweep.sort_unstable();
    sweep.dedup();
    assert!(sweep.len() >= 2, "the sweep brackets the closure");
    for native_gen in sweep {
        let (row, control, _) = publisher.publish_stamped(&["0", "1"], native_gen);
        assert_eq!(
            row.exec_attach_gen, native_gen,
            "the publisher stamps the swept word"
        );
        let mut rows = NativeBirthRows { row, control };
        let outcome = observe_exec_birth(
            &mut rows,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted,
        );
        if native_gen == closure {
            let (_, evidence) = outcome.expect("the equal generation observes");
            assert_eq!(evidence.attach_generation(), closure);
        } else {
            assert_eq!(
                outcome,
                Err(BirthObservationRefusal::GenerationMismatch),
                "native gen {native_gen} under closure {closure} refuses"
            );
        }
    }
}

#[test]
fn object_journal_session_birth_observation_refuses_per_producer() {
    // C1: every genuine producer gates observation with its own
    // finite refusal; nothing mints on any failure. Every row
    // below is natively published (only the publisher argv varies);
    // only the row-read ERRORS are injected.
    use crate::attach::{BirthObservationRefusal, observe_exec_birth};
    use p11scope_ebpf_common::journal_marker::MARKER_ADMIT_CAP;

    let publisher = NativePublisher::build();
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    scene.adapter.attest_key(&admitted).expect("key attests");
    // Marker readback: unpublished, dirty and foreign-exec native
    // words are not this birth's publication. (The admitted exec
    // is 0, so exec 1 is foreign.)
    for args in [
        &["0", "0", "0", "0", "1"][..],
        &["0", "0", "1"][..],
        &["1"][..],
    ] {
        let (row, control, _) = publisher.publish(args);
        let mut rows = NativeBirthRows { row, control };
        assert_eq!(
            observe_exec_birth(
                &mut rows,
                scene.fixture.binding(),
                scene.fixture.attachment(),
                &admitted
            ),
            Err(BirthObservationRefusal::MarkerNotReady),
            "publisher [{:?}]",
            args
        );
    }
    // Admission control, all natively produced: an admit/exec
    // mismatch trips the failed latch; 2^24 real admits spend
    // the cap exactly (failed still clear); 2^24 - 1 admits observe.
    let (ready_row, _, _) = publisher.publish(&["0", "1"]);
    let (_, latched, latched_wins) = publisher.publish(&["0", "1", "0", "1"]);
    assert_eq!(latched_wins, 0, "mismatch admits nothing");
    assert_eq!(latched.failed, 1, "mismatch trips the latch natively");
    let mut rows = NativeBirthRows {
        row: ready_row,
        control: latched,
    };
    assert_eq!(
        observe_exec_birth(
            &mut rows,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted
        ),
        Err(BirthObservationRefusal::LatchTripped)
    );
    let (ready_row, spent, spent_wins) = publisher.publish(&["0", "16777216"]);
    assert_eq!(spent_wins, MARKER_ADMIT_CAP);
    assert_eq!((spent.spent, spent.failed), (MARKER_ADMIT_CAP, 0));
    let mut rows = NativeBirthRows {
        row: ready_row,
        control: spent,
    };
    assert_eq!(
        observe_exec_birth(
            &mut rows,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted
        ),
        Err(BirthObservationRefusal::SpentExhausted)
    );
    let (ready_row, nearly, nearly_wins) =
        publisher.publish_stamped(&["0", "16777215"], scene.closure_generation());
    assert_eq!(nearly_wins, MARKER_ADMIT_CAP - 1);
    let mut rows = NativeBirthRows {
        row: ready_row,
        control: nearly,
    };
    observe_exec_birth(
        &mut rows,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    )
    .expect("below-cap control observes");
    // Attachment: a seal under another domain is not this
    // admission's successful attachment.
    let foreign_scene = Scene::new(image_default());
    let (ready_row, control, _) = publisher.publish(&["0", "1"]);
    let mut rows = NativeBirthRows {
        row: ready_row,
        control,
    };
    assert_eq!(
        observe_exec_birth(
            &mut rows,
            scene.fixture.binding(),
            foreign_scene.fixture.attachment(),
            &admitted
        ),
        Err(BirthObservationRefusal::AttachmentMismatch)
    );
    // Binding: the held pin must be bound to the admitted
    // domain/image/caller — any other naming refuses. Each cross
    // is genuinely bound under its own name and live pid, then
    // crossed against the admitted call. One image has one
    // holder, so a genuine cross always differs in caller too;
    // each cross below differs in caller plus the named
    // dimension (image, domain, image again).
    let (domain, image, _, _) = admitted.journal_binding();
    let mut crossed_children = Vec::new();
    let mut crossed = Vec::new();
    for (cross_domain, cross_image) in [
        (
            domain,
            ImageIdentity {
                task_cookie: image.task_cookie,
                exec_id: image.exec_id + 1,
            },
        ),
        (NativeDomainId::mint(), image),
        (
            domain,
            ImageIdentity {
                task_cookie: image.task_cookie,
                exec_id: image.exec_id + 2,
            },
        ),
    ] {
        let child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .die_with_parent()
            .spawn()
            .unwrap();
        crossed.push(
            scene
                .fixture
                .bind_extra(child.id(), cross_domain, cross_image),
        );
        crossed_children.push(child);
    }
    for misnamed in crossed {
        let (ready_row, control, _) = publisher.publish(&["0", "1"]);
        let mut rows = NativeBirthRows {
            row: ready_row,
            control,
        };
        assert_eq!(
            observe_exec_birth(
                &mut rows,
                scene.fixture.binding_for(misnamed),
                scene.fixture.attachment(),
                &admitted
            ),
            Err(BirthObservationRefusal::BindingMismatch)
        );
    }
    for mut child in crossed_children {
        child.kill().unwrap();
        child.wait().unwrap();
    }
    // Row reads: an unreadable marker or control row refuses (the
    // present side of each pair is real published bytes).
    let (ready_row, control, _) = publisher.publish(&["0", "1"]);
    let mut rows = FaultyRows {
        row: None,
        control: Some(control),
    };
    assert_eq!(
        observe_exec_birth(
            &mut rows,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted
        ),
        Err(BirthObservationRefusal::RowUnreadable)
    );
    let mut rows = FaultyRows {
        row: Some(ready_row),
        control: None,
    };
    assert_eq!(
        observe_exec_birth(
            &mut rows,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted
        ),
        Err(BirthObservationRefusal::RowUnreadable)
    );
    // Custody, last: reaping the fixture's own incarnation kills
    // the exact pin the primary binding holds. The binding still
    // names the admitted triple, so custody — not naming — refuses.
    scene.fixture.child.kill().unwrap();
    scene.fixture.child.wait().unwrap();
    let (ready_row, control, _) = publisher.publish(&["0", "1"]);
    let mut rows = NativeBirthRows {
        row: ready_row,
        control,
    };
    assert_eq!(
        observe_exec_birth(
            &mut rows,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted
        ),
        Err(BirthObservationRefusal::CustodyLost)
    );
}

#[test]
fn object_journal_session_exec_birth_recheck_withdraws_after_latch_or_cap() {
    // M6: an accepted birth is withdrawn at the next take: the
    // production recheck path re-runs the observation against
    // current native rows, so a latch tripped (or the cap spent)
    // after the first take refuses the second. Every row below
    // is natively published; only the take count advances.
    use crate::attach::{BirthObservationRefusal, ExecBirthSource};
    use crate::semantics_objects::journal::BirthEvidenceSource;

    let publisher = NativePublisher::build();
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    scene.adapter.attest_key(&admitted).expect("key attests");
    let (ready_row, control, _) =
        publisher.publish_stamped(&["0", "1"], scene.closure_generation());
    let mut first = ExecBirthSource::over(
        NativeBirthRows {
            row: ready_row,
            control,
        },
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    );
    first.take_birth_evidence().expect("below-cap birth takes");
    // The latch trips natively after the take (an admit/exec
    // mismatch); the same process re-taken refuses.
    let (_, latched, latched_wins) = publisher.publish(&["0", "1", "0", "1"]);
    assert_eq!(latched_wins, 0, "mismatch admits nothing");
    assert_eq!(latched.failed, 1, "mismatch trips the latch natively");
    let mut retake = ExecBirthSource::over(
        NativeBirthRows {
            row: ready_row,
            control: latched,
        },
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    );
    assert_eq!(
        retake.take_birth_evidence(),
        Err(BirthObservationRefusal::LatchTripped)
    );
    // Spending the cap natively after the take refuses the same way.
    let (_, spent, _) = publisher.publish(&["0", "16777216"]);
    let mut capped = ExecBirthSource::over(
        NativeBirthRows {
            row: ready_row,
            control: spent,
        },
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    );
    assert_eq!(
        capped.take_birth_evidence(),
        Err(BirthObservationRefusal::SpentExhausted)
    );
}

#[test]
fn object_journal_session_absence_birth_seals_on_quiet_history() {
    // Same native-positive selector now exercises actual collected H0,
    // the earlier genuine absence/cut and one retained witness.
    crate::semantic_capture::assert_actual_absence_birth_fixture();
}

#[test]
fn object_journal_session_absence_birth_refuses_per_producer() {
    // C1: every absence producer gates observation with its own
    // finite refusal; nothing mints on any failure. Rows are
    // natively published; the negative and the appearance pass
    // the production protocols; the router is real.
    use crate::attach::{BirthObservationRefusal, observe_absence_birth};

    let publisher = NativePublisher::build();
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    scene.adapter.attest_key(&admitted).expect("key attests");
    let (domain, _, _, _) = admitted.journal_binding();
    let full = scan_ranges_full();
    let closure = scene.closure_generation();
    // Marker: only the unmarked native word observes; a READY
    // publication or a DIRTY poisoning refuses.
    for args in [&["0", "1"][..], &["0", "0", "1"][..]] {
        let (row, control, _) = publisher.publish(args);
        let mut rows = NativeBirthRows { row, control };
        let mut router = scan_router(domain);
        assert_eq!(
            observe_absence_birth(
                &mut rows,
                absence_proof(
                    domain,
                    COOKIE,
                    SCAN_FILE,
                    0,
                    closure,
                    absence_entries_free(),
                    0
                ),
                scan_proof(domain, COOKIE, SCAN_FILE, 1, full.clone(), 0),
                &mut router,
                scene.fixture.binding(),
                scene.fixture.attachment(),
                &admitted,
            ),
            Err(BirthObservationRefusal::MarkerPublished),
            "publisher [{:?}]",
            args
        );
    }
    // Witness continuity: a negative of another process, or an
    // appearance of another process, domain, or file, is not this
    // birth's witness pair — whichever side drifts.
    let (row, control, _) = publisher.publish(&["0", "0", "0", "0", "1"]);
    for (negative_cookie, appearance_cookie) in [(COOKIE + 1, COOKIE + 1), (COOKIE, COOKIE + 1)] {
        let mut rows = NativeBirthRows { row, control };
        let mut router = scan_router(domain);
        assert_eq!(
            observe_absence_birth(
                &mut rows,
                absence_proof(
                    domain,
                    negative_cookie,
                    SCAN_FILE,
                    0,
                    closure,
                    absence_entries_free(),
                    0
                ),
                scan_proof(domain, appearance_cookie, SCAN_FILE, 1, full.clone(), 0),
                &mut router,
                scene.fixture.binding(),
                scene.fixture.attachment(),
                &admitted,
            ),
            Err(BirthObservationRefusal::AppearanceForeign),
            "negative {negative_cookie} appearance {appearance_cookie}"
        );
    }
    let mut rows = NativeBirthRows { row, control };
    let mut router = scan_router(domain);
    assert_eq!(
        observe_absence_birth(
            &mut rows,
            absence_proof(
                domain,
                COOKIE,
                SCAN_FILE,
                0,
                closure,
                absence_entries_free(),
                0
            ),
            scan_proof(domain, COOKIE, SCAN_FILE + 1, 1, full.clone(), 0),
            &mut router,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted,
        ),
        Err(BirthObservationRefusal::AppearanceForeign)
    );
    let mut rows = NativeBirthRows { row, control };
    let mut router = scan_router(domain);
    assert_eq!(
        observe_absence_birth(
            &mut rows,
            absence_proof(
                domain,
                COOKIE,
                SCAN_FILE,
                0,
                closure,
                absence_entries_free(),
                0
            ),
            scan_proof(
                NativeDomainId::mint(),
                COOKIE,
                SCAN_FILE,
                1,
                full.clone(),
                0
            ),
            &mut router,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted,
        ),
        Err(BirthObservationRefusal::AppearanceForeign)
    );
    // Generation: a negative that ran under another closure is
    // not this birth's witness.
    let mut rows = NativeBirthRows { row, control };
    let mut router = scan_router(domain);
    assert_eq!(
        observe_absence_birth(
            &mut rows,
            absence_proof(
                domain,
                COOKIE,
                SCAN_FILE,
                0,
                closure.wrapping_add(1),
                absence_entries_free(),
                0
            ),
            scan_proof(domain, COOKIE, SCAN_FILE, 1, full.clone(), 0),
            &mut router,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted,
        ),
        Err(BirthObservationRefusal::GenerationMismatch)
    );
    // Advancement: unchanged counters past the negative are a
    // re-presentation, not an appearance.
    let mut rows = NativeBirthRows { row, control };
    let mut router = scan_router(domain);
    assert_eq!(
        observe_absence_birth(
            &mut rows,
            absence_proof(
                domain,
                COOKIE,
                SCAN_FILE,
                0,
                closure,
                absence_entries_free(),
                0
            ),
            scan_proof(domain, COOKIE, SCAN_FILE, 0, full.clone(), 0),
            &mut router,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted,
        ),
        Err(BirthObservationRefusal::AppearanceNotAdvanced)
    );
    // New appearance: epochs the router already holds are not an
    // appearance (birth once, then re-present the same pair).
    let mut router = scan_router(domain);
    let mut rows = NativeBirthRows { row, control };
    observe_absence_birth(
        &mut rows,
        absence_proof(
            domain,
            COOKIE,
            SCAN_FILE,
            0,
            closure,
            absence_entries_free(),
            0,
        ),
        scan_proof(domain, COOKIE, SCAN_FILE, 1, full.clone(), 0),
        &mut router,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    )
    .expect("first presentation births");
    let mut rows = NativeBirthRows { row, control };
    assert_eq!(
        observe_absence_birth(
            &mut rows,
            absence_proof(
                domain,
                COOKIE,
                SCAN_FILE,
                0,
                closure,
                absence_entries_free(),
                0
            ),
            scan_proof(domain, COOKIE, SCAN_FILE, 1, full.clone(), 0),
            &mut router,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted,
        ),
        Err(BirthObservationRefusal::AppearanceRejected)
    );
}

#[test]
fn object_journal_session_absence_witness_refuses_moved_mapping() {
    // C1a(b): the disjoint-replacement reading is dead. A scan
    // that CONTAINS the watched mapping — the mremap shape (the
    // same file-backed mapping moved to disjoint addresses) —
    // cannot witness absence: the negative seal refuses with
    // Present, so the absence gate is unfirable and the positive
    // stays withheld. Identity decides, never addresses.
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    let (domain, _, _, _) = admitted.journal_binding();
    assert!(matches!(
        crate::attach::image_query::acquire_test_absence(
            domain,
            ImageIdentity {
                task_cookie: COOKIE,
                exec_id: EXEC,
            },
            SCAN_FILE,
            crate::attach::image_query::CompleteEpochs {
                local: 0,
                global: 0,
                fault: 0,
                sticky: 0,
                record_flags: 0,
            },
            absence_entries_mremapped(),
            scene.closure_generation(),
            absence_watched_keys(),
            absence_watched_identity(),
            |_, _| Ok(absence_watched_identity()),
            0,
        ),
        Err(crate::attach::image_query::ImageQueryRefusal::Present)
    ));
}

#[test]
fn object_journal_session_absence_withholds_positive_until_negative_commits() {
    // C1b: the positive stays withheld until the negative commits.
    // A refused negative leaves the router clean — the same
    // appearance still births once a committed negative precedes
    // it. (If the refused attempt had joined the appearance, the
    // retry would see AppearanceRejected instead of birthing.)
    use crate::attach::{BirthObservationRefusal, observe_absence_birth};

    let publisher = NativePublisher::build();
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    scene.adapter.attest_key(&admitted).expect("key attests");
    let (domain, _, _, _) = admitted.journal_binding();
    let full = scan_ranges_full();
    let closure = scene.closure_generation();
    let (row, control, _) = publisher.publish(&["0", "0", "0", "0", "1"]);
    let mut router = scan_router(domain);
    let mut rows = NativeBirthRows { row, control };
    assert_eq!(
        observe_absence_birth(
            &mut rows,
            absence_proof(
                domain,
                COOKIE,
                SCAN_FILE,
                0,
                closure.wrapping_add(1),
                absence_entries_free(),
                0
            ),
            scan_proof(domain, COOKIE, SCAN_FILE, 1, full.clone(), 0),
            &mut router,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted,
        ),
        Err(BirthObservationRefusal::GenerationMismatch)
    );
    let mut rows = NativeBirthRows { row, control };
    observe_absence_birth(
        &mut rows,
        absence_proof(
            domain,
            COOKIE,
            SCAN_FILE,
            0,
            closure,
            absence_entries_free(),
            0,
        ),
        scan_proof(domain, COOKIE, SCAN_FILE, 1, full.clone(), 0),
        &mut router,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    )
    .expect("the withheld appearance births once the negative commits");
}

#[test]
fn object_journal_session_absence_birth_refuses_stale_fence_pair() {
    // N15: a negative witness sealed under an old publication
    // fence cannot birth against a router that has advanced past
    // it, even beside a fresh appearance — the pair must be
    // current and consistent before the positive publishes, with
    // zero router joins on refusal. A fresh pair at the new fence
    // still births (no over-refusal).
    use crate::attach::{BirthObservationRefusal, observe_absence_birth};

    let publisher = NativePublisher::build();
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    scene.adapter.attest_key(&admitted).expect("key attests");
    let (domain, _, _, _) = admitted.journal_binding();
    let full = scan_ranges_full();
    let closure = scene.closure_generation();
    let (row, control, _) = publisher.publish(&["0", "0", "0", "0", "1"]);
    // The reviewer probe shape: a stale-fence negative (fence 0)
    // beside a fresh appearance the advanced router would join as
    // New (fence 1, fault 1). Pre-fix this births; post-fix it
    // refuses before the positive publishes.
    let mut router = scan_router(domain);
    router.audit(1, 0, 0);
    assert_eq!(router.fence(), 1, "the gap advanced the fence");
    let mut rows = NativeBirthRows { row, control };
    assert_eq!(
        observe_absence_birth(
            &mut rows,
            absence_proof(
                domain,
                COOKIE,
                SCAN_FILE,
                0,
                closure,
                absence_entries_free(),
                0
            ),
            scan_proof_at_fault(domain, COOKIE, SCAN_FILE, 1, full.clone(), 1, 1),
            &mut router,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted,
        ),
        Err(BirthObservationRefusal::NegativeFenceMismatch)
    );
    assert_eq!(
        router.counters().observations,
        0,
        "the refused pair joins nothing"
    );
    assert_eq!(router.instances_minted(), 0);
    // An internally consistent but stale pair (both fences 0)
    // refuses the same way: the negative is not current.
    let mut rows = NativeBirthRows { row, control };
    assert_eq!(
        observe_absence_birth(
            &mut rows,
            absence_proof(
                domain,
                COOKIE,
                SCAN_FILE,
                0,
                closure,
                absence_entries_free(),
                0
            ),
            scan_proof(domain, COOKIE, SCAN_FILE, 1, full.clone(), 0),
            &mut router,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted,
        ),
        Err(BirthObservationRefusal::NegativeFenceMismatch)
    );
    assert_eq!(
        router.counters().observations,
        0,
        "the refused pair joins nothing"
    );
    // Control: a fresh pair at the new fence still births.
    let mut fresh_router = scan_router(domain);
    fresh_router.audit(1, 0, 0);
    let mut rows = NativeBirthRows { row, control };
    observe_absence_birth(
        &mut rows,
        absence_proof(
            domain,
            COOKIE,
            SCAN_FILE,
            0,
            closure,
            absence_entries_free(),
            1,
        ),
        scan_proof_at_fault(domain, COOKIE, SCAN_FILE, 1, full.clone(), 1, 1),
        &mut fresh_router,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    )
    .expect("a current consistent pair births");
    assert_eq!(fresh_router.counters().observations, 1);
}

#[test]
fn object_journal_session_stale_negative_discards_on_gap_take() {
    // N15: the production take path discards an outstanding stale
    // negative on its gap: wiring the sealed pair, then taking
    // against the advanced router, refuses — and the refusal
    // consumes the single-shot pair, so no later take can recover
    // bootstrap through it. A fresh pair takes cleanly.
    use crate::attach::{AbsenceBirthSource, BirthObservationRefusal};
    use crate::semantics_objects::journal::BirthEvidenceSource;

    let publisher = NativePublisher::build();
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    scene.adapter.attest_key(&admitted).expect("key attests");
    let (domain, _, _, _) = admitted.journal_binding();
    let full = scan_ranges_full();
    let closure = scene.closure_generation();
    let (row, control, _) = publisher.publish(&["0", "0", "0", "0", "1"]);
    let mut router = scan_router(domain);
    router.audit(1, 0, 0);
    let mut source = AbsenceBirthSource::over(
        NativeBirthRows { row, control },
        absence_proof(
            domain,
            COOKIE,
            SCAN_FILE,
            0,
            closure,
            absence_entries_free(),
            0,
        ),
        scan_proof_at_fault(domain, COOKIE, SCAN_FILE, 1, full.clone(), 1, 1),
        &mut router,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    );
    assert_eq!(
        source.take_birth_evidence(),
        Err(BirthObservationRefusal::NegativeFenceMismatch)
    );
    assert_eq!(
        source.take_birth_evidence(),
        Err(BirthObservationRefusal::AppearanceRejected),
        "the refused take consumed the single-shot pair"
    );
    let mut fresh_router = scan_router(domain);
    fresh_router.audit(1, 0, 0);
    let mut fresh = AbsenceBirthSource::over(
        NativeBirthRows { row, control },
        absence_proof(
            domain,
            COOKIE,
            SCAN_FILE,
            0,
            closure,
            absence_entries_free(),
            1,
        ),
        scan_proof_at_fault(domain, COOKIE, SCAN_FILE, 1, full, 1, 1),
        &mut fresh_router,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    );
    fresh
        .take_birth_evidence()
        .expect("a current consistent pair takes");
}

#[test]
fn object_journal_session_birth_grant_binds_observed_words() {
    // C1: the grant binds the observed evidence, and the seal
    // re-checks fresh words: native truth that moved between
    // observation and seal (a scope-dirtied marker) refuses the
    // seal even though the grant attested. Fresh observation
    // itself refuses the natively dirtied row; the seal must
    // refuse the dirtied words however they arrive.
    use crate::attach::{BirthObservationRefusal, observe_exec_birth};
    use p11scope_ebpf_common::journal_marker::MARKER_DIRTY;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let publisher = NativePublisher::build();
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    let proof = scene.adapter.attest_key(&admitted).expect("key attests");
    let (row, control, _) = publisher.publish_stamped(&["0", "1"], scene.closure_generation());
    let mut rows = NativeBirthRows { row, control };
    let (token, evidence) = observe_exec_birth(
        &mut rows,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    )
    .expect("genuine producers observe");
    let grant = SessionBirthGrant::issue_for_native_row_test(
        &token,
        proof,
        BirthKind::ExecMarker,
        0,
        scene.closure_generation(),
        evidence,
    );
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    let birth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("observed grant attests");
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    // Native truth moved: a fresh run dirties the marker through
    // the real dirty() leaf (no admits: an admit after dirty
    // would trip the latch natively); fresh observation refuses it.
    let (dirty_row, dirty_control, _) = publisher.publish(&["0", "0", "1"]);
    assert_eq!(dirty_row.journal_bootstrap, MARKER_DIRTY);
    let mut dirty_rows = NativeBirthRows {
        row: dirty_row,
        control: dirty_control,
    };
    assert_eq!(
        observe_exec_birth(
            &mut dirty_rows,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted
        ),
        Err(BirthObservationRefusal::MarkerNotReady)
    );
    let moved = SessionBirthEvidence::scripted(
        (COOKIE, EXEC),
        MARKER_DIRTY,
        0,
        scene.closure_generation(),
        scene.fixture.binding().pin().start_time().unwrap(),
    );
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let failure = scene
        .seal_explicit(&audit, &birth, frontier, moved)
        .expect_err("dirtied marker refuses the seal");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
}

#[test]
fn object_journal_void_preserves_unbounded_abandonment() {
    // C2: BEGIN -> collision ABANDON -> fault audit. The void must
    // preserve the staged unbounded abandonment as a permanent
    // incarnation refusal: rebirth at the void fence (even via
    // absence, which the fence would otherwise permit) never
    // recovers, and new calls never produce positive effects while
    // the abandoned provider frame remains capable.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let outer = begin_bytes(1, 1, create, 0);
    scene.ingest(&outer);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    let failure = scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    // The void fence would otherwise permit an absence rebirth; the
    // preserved abandonment refuses the incarnation instead.
    let fence = scene.adapter.consumed_through;
    let readmitted = scene.fixture.admit();
    let reproof = scene.adapter.attest_key(&readmitted).expect("key rebinds");
    assert_eq!(reproof, proof);
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let grant = SessionBirthGrant::scripted(
        reproof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let retry = scene
        .seal_at(&rebirth, 8)
        .expect_err("abandoned incarnation never recovers");
    assert_eq!(retry.gap, JournalGap::DomainTainted);
    assert!(scene.model.project().objects.is_empty());
}

#[test]
fn object_journal_unlocalized_void_preserves_unbounded_abandonment() {
    // N1 twin (keyrows C1's first step): BEGIN -> collision ABANDON
    // -> unlocalized raw disposal, the `void_ingest_break` path the
    // running re-arm takes on every re-arm. The void must preserve
    // the staged unbounded abandonment before refusing every key
    // and dropping staged custody: with no key to account it, the
    // abandoned image is tainted (unknown continuing effects), so
    // the frame never rebirths.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let outer = begin_bytes(1, 1, create, 0);
    scene.ingest(&outer);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let failure = scene.adapter.refuse_disposed_raw(
        &mut scene.model,
        std::iter::empty(),
        true,
        JournalGap::Malformed,
    );
    assert_eq!(failure.gap, JournalGap::Malformed);
    assert!(
        scene.adapter.image_tainted_for_test((COOKIE, EXEC)),
        "the unaccounted abandonment taints its image"
    );
    // The taint survives the re-sync above the void fence, so the
    // abandoned frame never rebirths past the loss.
    let producers = scene.producers();
    assert!(producers.journal_linked());
    assert!(scene.adapter.bind_resource_producers(&producers));
    let cut = crate::events::EventDrain::over_domain(
        crate::events::ScriptedRecords::records(Vec::<Vec<u8>>::new(), 1),
        scene.retained_events.clone(),
    )
    .consumption_cut()
    .expect("an idle drain names its cut");
    let resolved = scene.adapter.resolve_birth_cut(&cut, &producers);
    assert!(
        resolved.is_ok(),
        "the linked lane re-syncs: {:?}",
        resolved.err()
    );
    let admitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted),
        "the abandoned frame never rebirths"
    );
}

#[test]
fn object_journal_ingest_break_void_preserves_unbounded_abandonment() {
    // Keyrows C1 twin 1 (N1 on the reshaped path): BEGIN ->
    // collision ABANDON -> ingest-break void. The reshaped void
    // (preserve -> fence -> staged-clear, refusing no key) must
    // still preserve the staged unbounded abandonment first: with
    // no key to account it, the abandoned image is tainted, so
    // the frame never rebirths.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let outer = begin_bytes(1, 1, create, 0);
    scene.ingest(&outer);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let consumed = scene.adapter.consumed_through;
    let failure = scene
        .adapter
        .void_ingest_break_inner(&mut scene.model, JournalGap::IngestBreakLoss);
    assert_eq!(failure.gap, JournalGap::IngestBreakLoss);
    assert_eq!(
        failure.fence,
        Some(consumed),
        "the reshaped void records its fence"
    );
    assert!(
        scene.adapter.image_tainted_for_test((COOKIE, EXEC)),
        "the unaccounted abandonment taints its image on the reshaped path"
    );
    assert!(
        scene.adapter.invalidated,
        "the reshaped void still invalidates the stream"
    );
    // The taint survives the re-sync above the void fence, so the
    // abandoned frame never rebirths past the loss.
    let producers = scene.producers();
    assert!(producers.journal_linked());
    assert!(scene.adapter.bind_resource_producers(&producers));
    let cut = crate::events::EventDrain::over_domain(
        crate::events::ScriptedRecords::records(Vec::<Vec<u8>>::new(), 1),
        scene.retained_events.clone(),
    )
    .consumption_cut()
    .expect("an idle drain names its cut");
    let resolved = scene.adapter.resolve_birth_cut(&cut, &producers);
    assert!(
        resolved.is_ok(),
        "the linked lane re-syncs: {:?}",
        resolved.err()
    );
    let admitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted),
        "the abandoned frame never rebirths"
    );
}

#[test]
fn object_journal_ingest_break_void_raises_voided_through_at_once() {
    // Like reject_audit: the ingest-break void binds future births
    // at void time, not only at the next re-sync.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let consumed = scene.adapter.consumed_through;
    assert!(consumed > 0, "the void covers consumed history");
    assert_eq!(
        scene.adapter.voided_through_for_test(),
        0,
        "nothing voided before the break"
    );
    let failure = scene
        .adapter
        .void_ingest_break_inner(&mut scene.model, JournalGap::IngestBreakLoss);
    assert_eq!(failure.fence, Some(consumed), "the void records its fence");
    assert_eq!(
        scene.adapter.voided_through_for_test(),
        consumed,
        "the void binds future births at once, like reject_audit"
    );
}

#[test]
fn object_journal_ingest_break_void_fences_every_domain() {
    // Keyrows C1 twin 2: the reshaped void fences the consumed
    // history on EVERY key — registered and unregistered — and
    // records the loss on every model-held domain, without
    // refusing any key. Old proofs stay dead across the re-sync:
    // a seal on the pre-void birth refuses below the fence.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    // A second provider instance on the same image: its own
    // admission authority, hence a distinct key. It attests
    // before any seal converts (a later attestation would meet
    // a sealed image) and never seals (unregistered).
    let mut other = AttestationFixture::new(image_default());
    let unregistered = scene
        .adapter
        .attest_key(&other.admit_session(0x2222_2222_2222_2222))
        .expect("second key attests");
    assert_ne!(
        proof.key, unregistered.key,
        "the twin covers two distinct keys"
    );
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal registers");
    let consumed = scene.adapter.consumed_through;
    let failure = scene
        .adapter
        .void_ingest_break_inner(&mut scene.model, JournalGap::IngestBreakLoss);
    assert_eq!(failure.gap, JournalGap::IngestBreakLoss);
    assert_eq!(failure.fence, Some(consumed));
    for (who, key) in [
        ("registered", proof.key),
        ("unregistered", unregistered.key),
    ] {
        let state = scene.adapter.keys.get(&key).expect("fenced key");
        assert_eq!(state.void_fence, consumed, "{who} key fenced");
        assert!(!state.refused, "{who} key not refused");
    }
    assert!(
        scene.adapter.keys[&proof.key].bootstraps.is_empty(),
        "the void clears pinned bootstraps"
    );
    let producers = scene.producers();
    assert!(scene.adapter.bind_resource_producers(&producers));
    let cut = crate::events::EventDrain::over_domain(
        crate::events::ScriptedRecords::records(Vec::<Vec<u8>>::new(), 1),
        scene.retained_events.clone(),
    )
    .consumption_cut()
    .expect("an idle drain names its cut");
    scene
        .adapter
        .resolve_birth_cut(&cut, &producers)
        .expect("the linked lane re-syncs");
    assert_eq!(
        scene.adapter.keys[&proof.key].void_fence, consumed,
        "the fence survives the re-sync"
    );
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("the pre-void birth refuses below the fence");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
}

/// Owner-backed harness for scoped-void twins: the real
/// JointCaptureOwner (pool-backed ledger, real preflight) with a
/// standalone attestation fixture and descriptors, so birth/seal
/// setup runs against the owner's own adapter/model and the void
/// runs through the production owner path.
struct OwnerHarness {
    owner: super::joint_driver::JointCaptureOwner,
    pool: crate::semantics_edge::resources::SemanticResourcePool,
    fixture: AttestationFixture,
    descriptors:
        [p11scope_ebpf_common::object_wire::ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
    pending_claims: VecDeque<(String, u64)>,
    paired_admissions: BTreeMap<u64, u64>,
}

impl OwnerHarness {
    fn new(image: ImageIdentity) -> Self {
        Self::new_with_limits(image, JournalLimits::policy())
    }

    fn new_with_limits(image: ImageIdentity, limits: JournalLimits) -> Self {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let descriptors = publish_object_descriptors();
        assert!(verify_object_descriptors(&descriptors));
        let pool = SemanticResourcePool::default();
        let owner = super::joint_driver::JointCaptureOwner::new(limits, pool.reserver());
        let mut harness = Self {
            owner,
            pool,
            fixture: AttestationFixture::new(image),
            descriptors,
            pending_claims: VecDeque::new(),
            paired_admissions: BTreeMap::new(),
        };
        harness.install_observed_closure();
        harness
    }

    fn closure_generation(&self) -> u64 {
        self.fixture.attachment().generation()
    }

    fn install_observed_closure(&mut self) {
        let grant = SessionClosureGrant::observe(self.fixture.attachment());
        let _ = self.owner.adapter_mut().install_closure_grant(&grant);
    }

    fn attest(&mut self) -> JournalDomainProof {
        let admitted = self
            .fixture
            .admit_session_function(SESSION, "C_CreateObject");
        let proof = self
            .owner
            .adapter_mut()
            .attest_key(&admitted)
            .expect("key attests");
        self.pending_claims
            .push_back(("C_CreateObject".into(), SESSION));
        proof
    }

    fn prepare_claims(&mut self) {
        let image = (self.fixture.image.task_cookie, self.fixture.image.exec_id);
        if self.owner.adapter().is_tainted(image) {
            return;
        }
        let mut inputs: Vec<(u64, u32, Event)> = self
            .owner
            .adapter()
            .open
            .values()
            .filter(|entry| entry.image == image && entry.converted_ticket.is_none())
            .map(|entry| {
                let event = entry
                    .end
                    .map(|end| end.end.payload_base().event)
                    .unwrap_or_else(|| original_for_validated_begin(&entry.begin));
                (entry.begin_ordinal, entry.function, event)
            })
            .collect();
        inputs.extend(
            self.owner
                .adapter()
                .refused
                .iter()
                .filter(|entry| entry.image == image)
                .map(|entry| {
                    (
                        entry.cut,
                        entry.function,
                        Event {
                            ts_ns: entry.entry_ns + 100,
                            duration_ns: 100,
                            pid_tgid: entry.pid_tgid,
                            session: entry.session,
                            slot_id: entry.slot_id,
                            mechanism: entry.mechanism,
                            flags: entry.flags,
                            slot: entry.slot,
                            user_type: entry.user_type,
                            capture: entry.capture,
                            image: ImageIdentity {
                                task_cookie: image.0,
                                exec_id: image.1,
                            },
                            ..Event::default()
                        },
                    )
                }),
        );
        self.admit_paired_inputs(inputs);
    }

    fn admit_paired_inputs(&mut self, mut inputs: Vec<(u64, u32, Event)>) {
        inputs.sort_by_key(|input| input.0);
        for (cut, function, event) in inputs {
            if self.paired_admissions.contains_key(&cut) {
                continue;
            }
            let Some(index) = self.pending_claims.iter().position(|(name, session)| {
                function_id(name) == function && *session == event.session
            }) else {
                continue;
            };
            let (name, _) = self
                .pending_claims
                .remove(index)
                .expect("selected fixture input");
            let admitted = self.fixture.admit_original_event(&name, event);
            self.owner
                .adapter_mut()
                .attest_key(&admitted)
                .expect("paired input admits");
            self.paired_admissions.insert(cut, admitted.h0_ordinal());
        }
    }

    fn ingest(&mut self, bytes: &[u8]) -> JournalDisposition {
        let record = decode_journal_record(bytes, &self.descriptors).expect("test bytes decode");
        self.owner
            .adapter_mut()
            .ingest_any(JournalIngestItem::Journal(record))
    }

    fn ingest_ordinary(&mut self, event: Event) -> JournalDisposition {
        let decoded = crate::events::DecodedEventRecord {
            joint_resource: None,
            base: crate::semantic_capture::event_record_with_routing(
                event,
                InstanceStamp::default(),
                0,
            ),
            object: None,
        };
        self.owner
            .adapter_mut()
            .ingest_any(JournalIngestItem::Ordinary(decoded))
    }

    fn ingest_quiet(&mut self, event: Event) -> JournalDisposition {
        let decoded = crate::events::DecodedEventRecord {
            joint_resource: None,
            base: crate::semantic_capture::event_record_with_routing(
                event,
                InstanceStamp::default(),
                0,
            ),
            object: None,
        };
        self.owner.adapter_mut().ingest_any_from_raw(
            JournalIngestItem::Ordinary(decoded),
            None,
            true,
        )
    }

    /// One seal with paired claims for staged history: the birth
    /// receipt verifies (or re-verifies) against retained truth.
    fn seal_empty(&mut self, bootstrap: &BootstrapReceipt) -> Result<SealSuccess, SealFailure> {
        self.install_observed_closure();
        self.prepare_claims();
        let frontier = self.owner.adapter().consumed_frontier();
        let audit = JournalAuditReceipt::scripted(
            7,
            7,
            None,
            0,
            H3DispositionEvidence::scripted_clean(self.fixture.next_token),
            self.closure_generation(),
        );
        let cell = ScriptedFaultCell::steady(audit.fault_after);
        let mut births =
            ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(bootstrap));
        let (adapter, model) = self.owner.parts();
        adapter.seal(&mut *model, &audit, bootstrap, frontier, &mut births, &cell)
    }
}

#[test]
fn scoped_void_keeps_disjoint_attach_birth_authority() {
    // A sealed AttachObserved receipt on a healthy image survives
    // an unrelated scoped void (stuck session plus shed unbound
    // barrier) through the real owner. The scoped path leaves the
    // healthy key's fence and the global void cut alone, so
    // re-verification must succeed; a stream-wide watermark would
    // refuse it as AttachHistoryBroken.
    use super::joint_driver::JointVoidScope;

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let sign = function_id("C_Sign");
    let shape = begin_bytes(1, 1, create, 0);
    let mut affecting = ordinary_for(&shape, 0);
    affecting.slot = 99;
    affecting.target_function = sign;
    harness.ingest_ordinary(affecting);
    let proof = harness.attest();
    // A second provider instance on the same image: its own
    // admission authority, hence a distinct key (same-image
    // sessions separate by caller/router). It attests before any
    // seal converts (a later attestation would meet a sealed
    // image) and never seals.
    let mut stuck_fixture = AttestationFixture::new(image_default());
    let stuck_admitted = stuck_fixture.admit_session_function(SESSION, "C_CreateObject");
    let stuck_proof = harness
        .owner
        .adapter_mut()
        .attest_key(&stuck_admitted)
        .expect("stuck key attests");
    assert_ne!(
        proof.key, stuck_proof.key,
        "the twin covers two distinct keys"
    );
    let begin = begin_bytes(1, 1, create, 0);
    harness.ingest(&begin);
    harness.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let birth = BootstrapReceipt::attest(
        harness.owner.adapter(),
        &SessionBirthGrant::scripted(
            proof,
            BirthKind::AttachObserved,
            1,
            harness.closure_generation(),
        ),
    )
    .expect("pre-existing image births as attach-observed");
    harness.seal_empty(&birth).expect("healthy receipt seals");
    let fence_before = harness
        .owner
        .adapter()
        .keys
        .get(&proof.key)
        .expect("healthy key")
        .void_fence;
    assert_eq!(
        harness.owner.adapter().voided_through_for_test(),
        0,
        "nothing voided before the scoped break"
    );
    // An unbound barrier the scoped void sheds.
    let barrier_image = (COOKIE + 2, EXEC + 2);
    let barrier = begin_bytes_image(1, 9, create, 0, barrier_image);
    harness.ingest(&barrier);
    assert!(
        harness.owner.adapter().has_seal_barrier(),
        "the unbound BEGIN bars seals before the void"
    );
    // Direct fixture ingests mark the stream broken; the watchdog
    // scenario models a linked lane with its stream position
    // intact, so clear the flag before the scoped break.
    harness.owner.adapter_mut().stream_broken = false;
    let key = stuck_proof.key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(true),
        "the scoped void applies"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    assert_eq!(
        harness
            .owner
            .adapter()
            .keys
            .get(&proof.key)
            .expect("healthy key")
            .void_fence,
        fence_before,
        "the healthy key fence stays put across the scoped void"
    );
    assert_eq!(
        harness.owner.adapter().voided_through_for_test(),
        0,
        "the global void cut stays put across the scoped void"
    );
    assert!(
        !harness.owner.adapter().has_seal_barrier(),
        "the scoped void sheds the unbound barrier"
    );
    // The stuck key carries the scoped evidence in its own fence:
    // a below-fence birth refuses while the healthy receipt seals.
    assert_eq!(
        BootstrapReceipt::attest(
            harness.owner.adapter(),
            &SessionBirthGrant::scripted(
                stuck_proof,
                BirthKind::AttachObserved,
                0,
                harness.closure_generation(),
            ),
        ),
        Err(BirthRefusal::BelowVoidFence),
        "the stuck key refuses below its scoped fence"
    );
    harness
        .seal_empty(&birth)
        .expect("the unchanged receipt re-verifies after the scoped void");
}

#[test]
fn scoped_void_keeps_disjoint_absence_birth_authority() {
    // AbsenceAppearance arm: a sealed absence receipt on a healthy
    // image survives an unrelated scoped void through the real
    // owner, like the attach arm above.
    use super::joint_driver::JointVoidScope;

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let shape = begin_bytes(1, 1, create, 0);
    let mut seen = ordinary_for(&shape, 0);
    seen.slot = 99;
    harness.ingest_quiet(seen);
    let proof = harness.attest();
    // A second provider instance on the same image: its own
    // admission authority, hence a distinct key (same-image
    // sessions separate by caller/router). It attests before any
    // seal converts (a later attestation would meet a sealed
    // image) and never seals.
    let mut stuck_fixture = AttestationFixture::new(image_default());
    let stuck_admitted = stuck_fixture.admit_session_function(SESSION, "C_CreateObject");
    let stuck_proof = harness
        .owner
        .adapter_mut()
        .attest_key(&stuck_admitted)
        .expect("stuck key attests");
    assert_ne!(
        proof.key, stuck_proof.key,
        "the twin covers two distinct keys"
    );
    let begin = begin_bytes(1, 1, create, 0);
    harness.ingest(&begin);
    harness.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let birth = BootstrapReceipt::attest(
        harness.owner.adapter(),
        &SessionBirthGrant::scripted(
            proof,
            BirthKind::AbsenceAppearance,
            1,
            harness.closure_generation(),
        ),
    )
    .expect("observed quiet life births as absence");
    harness.seal_empty(&birth).expect("healthy receipt seals");
    let fence_before = harness
        .owner
        .adapter()
        .keys
        .get(&proof.key)
        .expect("healthy key")
        .void_fence;
    // An unbound barrier the scoped void sheds.
    let barrier_image = (COOKIE + 2, EXEC + 2);
    let barrier = begin_bytes_image(1, 9, create, 0, barrier_image);
    harness.ingest(&barrier);
    assert!(
        harness.owner.adapter().has_seal_barrier(),
        "the unbound BEGIN bars seals before the void"
    );
    // Direct fixture ingests mark the stream broken; the watchdog
    // scenario models a linked lane with its stream position
    // intact, so clear the flag before the scoped break.
    harness.owner.adapter_mut().stream_broken = false;
    let key = stuck_proof.key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(true),
        "the scoped void applies"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    assert_eq!(
        harness
            .owner
            .adapter()
            .keys
            .get(&proof.key)
            .expect("healthy key")
            .void_fence,
        fence_before,
        "the healthy key fence stays put across the scoped void"
    );
    assert_eq!(
        harness.owner.adapter().voided_through_for_test(),
        0,
        "the global void cut stays put across the scoped void"
    );
    assert!(
        !harness.owner.adapter().has_seal_barrier(),
        "the scoped void sheds the unbound barrier"
    );
    harness
        .seal_empty(&birth)
        .expect("the unchanged receipt re-verifies after the scoped void");
}

#[test]
fn scoped_break_is_retried_after_temporary_pool_refusal() {
    // A scoped void the pool cannot pay for yet keeps its pending
    // break for retry: the refused tick applies nothing (no fence,
    // no wipe) and the next tick, once payable, voids exactly
    // once. Dropping the scope on refusal would let collection
    // resume without the owed fence, wipe or failure.
    use super::joint_driver::{JointVoidScope, RawQuantumRefusal};

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let proof = harness.attest();
    let barrier_image = (COOKIE + 2, EXEC + 2);
    let barrier = begin_bytes_image(1, 9, create, 0, barrier_image);
    harness.ingest(&barrier);
    assert!(
        harness.owner.adapter().has_seal_barrier(),
        "the unbound BEGIN bars seals before the void"
    );
    harness.owner.adapter_mut().stream_broken = false;
    let key = proof.key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    let bound = harness
        .owner
        .void_storage_bound_for_test()
        .expect("finite void bound");
    let snapshot = harness.pool.snapshot();
    let room = snapshot.limit_bytes - snapshot.charged_bytes;
    assert!(room >= bound, "the pool could pay before the hold");
    let hold = harness
        .pool
        .reserver()
        .reserve(room - (bound - 1))
        .expect("the hold leaves the void unpaid");
    let refused = harness.owner.void_ingest_break();
    assert!(
        matches!(refused, Err(RawQuantumRefusal::Resource(_))),
        "the unpaid void refuses with its pool shortage, got {refused:?}"
    );
    assert_eq!(
        harness
            .owner
            .adapter()
            .keys
            .get(&proof.key)
            .expect("stuck key")
            .void_fence,
        0,
        "the refused void fences nothing"
    );
    assert!(
        harness.owner.adapter().has_seal_barrier(),
        "the refused void wipes nothing"
    );
    drop(hold);
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(true),
        "the retried void applies once the pool can pay"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the retried void takes the scoped branch"
    );
    assert!(
        harness
            .owner
            .adapter()
            .keys
            .get(&proof.key)
            .expect("stuck key")
            .void_fence
            > 0,
        "the retried void fences its stuck key"
    );
    assert!(
        !harness.owner.adapter().has_seal_barrier(),
        "the retried void sheds the barrier"
    );
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(false),
        "the void applies exactly once"
    );
}

#[test]
fn scoped_barrier_shed_preserves_unbounded_abandonment() {
    // A collision ABANDON on an unbound barrier open is already
    // evidence of a provider effect with no known end. The scoped
    // void sheds the barrier but must preserve the permanent
    // image taint (like the stream path), so later attestation
    // refuses instead of rebirthing past erased evidence.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::JointVoidScope;

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    harness.ingest(&begin);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(
        harness.ingest(&abandon),
        JournalDisposition::AbandonStaged,
        "the collision abandonment stages"
    );
    assert!(
        harness.owner.adapter().has_seal_barrier(),
        "the unbound open bars seals before the void"
    );
    harness.owner.adapter_mut().stream_broken = false;
    // No stuck rows survive to name (their history went with the
    // rows); the void still sheds the seal-barring unbound staging.
    harness.owner.break_scoped_after_running_abandon(&[]);
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(true),
        "the scoped void applies"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    assert!(
        !harness.owner.adapter().has_seal_barrier(),
        "the scoped void sheds the unbound barrier"
    );
    assert!(
        harness
            .owner
            .adapter()
            .image_tainted_for_test((COOKIE, EXEC)),
        "the erased unbounded abandonment taints its image"
    );
    let admitted = harness.fixture.admit();
    assert_eq!(
        harness.owner.adapter_mut().attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted),
        "the abandoned image never rebirths"
    );
}

#[test]
fn scoped_preserve_keeps_unclaimed_sibling_on_shared_image() {
    // Two collision abandonments name only the stuck key on a
    // shared image; a live sibling key claims neither shape.
    // Preservation must doom exactly the stuck key against the
    // original liveness basis: the second abandonment must not
    // see the first doom's refusal and retire the healthy
    // sibling as a sole survivor, nor taint the shared image.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::JointVoidScope;

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let stuck_first = harness.attest();
    let stuck_proof = harness.attest();
    assert_eq!(
        stuck_first.key, stuck_proof.key,
        "the twin pairs two claims on one stuck key"
    );
    let mut sibling_fixture = AttestationFixture::new(image_default());
    let sibling_admitted = sibling_fixture.admit_session_function(SESSION, "C_CreateObject");
    let sibling_proof = harness
        .owner
        .adapter_mut()
        .attest_key(&sibling_admitted)
        .expect("sibling key attests");
    assert_ne!(
        stuck_proof.key, sibling_proof.key,
        "the twin covers two distinct keys"
    );
    for sequence in [1u64, 2] {
        let mut begin = begin_bytes(1, sequence, create, 0);
        put_u64(&mut begin, 80, SESSION);
        assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
        let abandon = abandon_bytes(1, sequence, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
        assert_eq!(
            harness.ingest(&abandon),
            JournalDisposition::AbandonStaged,
            "the collision abandonment stages"
        );
    }
    harness.prepare_claims();
    let image = (COOKIE, EXEC);
    assert!(
        harness.owner.adapter().key_is_live(stuck_proof.key),
        "precondition: the stuck key is live before the void"
    );
    assert!(
        harness.owner.adapter().key_is_live(sibling_proof.key),
        "precondition: the sibling key is live before the void"
    );
    let live = harness.owner.adapter().live_keys_for_image(image);
    assert_eq!(live.len(), 2, "precondition: both keys share liveness");
    let abandoned: Vec<StagedShape> = harness
        .owner
        .adapter()
        .open
        .values()
        .filter(|entry| entry.abandon.is_some())
        .map(shape_of_entry)
        .collect();
    assert_eq!(abandoned.len(), 2, "precondition: two abandonments stage");
    for shape in &abandoned {
        let naming: Vec<JournalDomainKey> = harness
            .owner
            .adapter()
            .claimants_naming(shape)
            .map(|m| {
                m.iter()
                    .filter(|(key, ordinals)| !ordinals.is_empty() && live.contains(key))
                    .map(|(key, _)| *key)
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(
            naming,
            vec![stuck_proof.key],
            "precondition: the abandoned shape names only the stuck key"
        );
    }
    harness.owner.adapter_mut().stream_broken = false;
    let key = stuck_proof.key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(true),
        "the scoped void applies"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    assert!(
        harness.owner.adapter().proof_refused_for_test(stuck_proof),
        "the stuck key keeps its abandonment refusal"
    );
    assert!(
        !harness
            .owner
            .adapter()
            .proof_refused_for_test(sibling_proof),
        "the unclaimed sibling stays unrefused"
    );
    assert!(
        !harness.owner.adapter().image_tainted_for_test(image),
        "attributed abandonments never taint their shared image"
    );
}

#[test]
fn scoped_preserve_dooms_sole_live_key() {
    // One live key faces its own collision abandonment: the
    // sole survivor is doomed without consulting claims, and
    // the attributed image never taints.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::JointVoidScope;

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let proof = harness.attest();
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(
        harness.ingest(&abandon),
        JournalDisposition::AbandonStaged,
        "the collision abandonment stages"
    );
    assert!(
        harness.owner.adapter().key_is_live(proof.key),
        "precondition: the key is live before the void"
    );
    harness.owner.adapter_mut().stream_broken = false;
    let key = proof.key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(true),
        "the scoped void applies"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    assert!(
        harness.owner.adapter().proof_refused_for_test(proof),
        "the sole key keeps its abandonment refusal"
    );
    assert!(
        !harness
            .owner
            .adapter()
            .image_tainted_for_test((COOKIE, EXEC)),
        "an attributed abandonment never taints its image"
    );
}

#[test]
fn scoped_preserve_taints_unclaimed_shared_abandonment() {
    // Two live keys share an image, but neither claims the
    // staged collision abandonment: with no live claimant to
    // doom, the image taints instead, and neither key is
    // refused.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::JointVoidScope;

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let first = harness.attest();
    let mut other_fixture = AttestationFixture::new(image_default());
    let other_admitted = other_fixture.admit_session_function(SESSION, "C_CreateObject");
    let second = harness
        .owner
        .adapter_mut()
        .attest_key(&other_admitted)
        .expect("sibling key attests");
    assert_ne!(first.key, second.key, "the twin covers two keys");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(
        harness.ingest(&abandon),
        JournalDisposition::AbandonStaged,
        "the collision abandonment stages"
    );
    assert!(
        harness.owner.adapter().key_is_live(first.key)
            && harness.owner.adapter().key_is_live(second.key),
        "precondition: both keys are live before the void"
    );
    harness.owner.adapter_mut().stream_broken = false;
    let key = first.key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(true),
        "the scoped void applies"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    assert!(
        harness
            .owner
            .adapter()
            .image_tainted_for_test((COOKIE, EXEC)),
        "the unclaimed abandonment taints its image"
    );
    assert!(
        !harness.owner.adapter().proof_refused_for_test(first)
            && !harness.owner.adapter().proof_refused_for_test(second),
        "taint precedence refuses neither key"
    );
    assert!(
        harness.owner.adapter().open.is_empty(),
        "the drained image keeps no opens"
    );
}

#[test]
fn scoped_preserve_taint_takes_precedence_over_competing_doom() {
    // Codex fix4-review finding 2 (folded in fix6): one
    // collision abandonment named by the stuck key competes with
    // an unclaimed collision abandonment on the same shared
    // image. Taint takes precedence: the image taints and
    // neither key is refused — the stuck key's doom decision
    // must not land on a tainted image. Mutating calls only:
    // neutral abandonments skip preservation since fix5, so the
    // unclaimed shape uses a second mutating function no claim
    // names.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::JointVoidScope;

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let destroy = function_id("C_DestroyObject");
    let stuck_first = harness.attest();
    let stuck_proof = harness.attest();
    assert_eq!(
        stuck_first.key, stuck_proof.key,
        "the twin pairs two claims on one stuck key"
    );
    let mut sibling_fixture = AttestationFixture::new(image_default());
    let sibling_admitted = sibling_fixture.admit_session_function(SESSION, "C_CreateObject");
    let sibling_proof = harness
        .owner
        .adapter_mut()
        .attest_key(&sibling_admitted)
        .expect("sibling key attests");
    assert_ne!(
        stuck_proof.key, sibling_proof.key,
        "the twin covers two distinct keys"
    );
    // The claimed shape: a session create the stuck key names.
    let mut begin = begin_bytes(1, 1, create, 0);
    put_u64(&mut begin, 80, SESSION);
    assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
    assert_eq!(
        harness.ingest(&abandon_bytes(
            1,
            1,
            JOURNAL_REASON_ENTRY_COLLISION,
            (COOKIE, EXEC)
        )),
        JournalDisposition::AbandonStaged,
        "the claimed collision abandonment stages"
    );
    // The unclaimed shape: a destroy no claim names (neither
    // key attested it, and every claim names a create).
    let unclaimed = begin_bytes(1, 2, destroy, 0);
    assert_eq!(
        harness.ingest(&unclaimed),
        JournalDisposition::BeginAdmitted
    );
    assert_eq!(
        harness.ingest(&abandon_bytes(
            1,
            2,
            JOURNAL_REASON_ENTRY_COLLISION,
            (COOKIE, EXEC)
        )),
        JournalDisposition::AbandonStaged,
        "the unclaimed collision abandonment stages"
    );
    harness.prepare_claims();
    let image = (COOKIE, EXEC);
    assert!(
        harness.owner.adapter().key_is_live(stuck_proof.key),
        "precondition: the stuck key is live before the void"
    );
    assert!(
        harness.owner.adapter().key_is_live(sibling_proof.key),
        "precondition: the sibling key is live before the void"
    );
    let live = harness.owner.adapter().live_keys_for_image(image);
    assert_eq!(live.len(), 2, "precondition: both keys share liveness");
    let abandoned: Vec<StagedShape> = harness
        .owner
        .adapter()
        .open
        .values()
        .filter(|entry| entry.abandon.is_some())
        .map(shape_of_entry)
        .collect();
    assert_eq!(abandoned.len(), 2, "precondition: two abandonments stage");
    let mut namings: Vec<Vec<JournalDomainKey>> = abandoned
        .iter()
        .map(|shape| {
            harness
                .owner
                .adapter()
                .claimants_naming(shape)
                .map(|m| {
                    m.iter()
                        .filter(|(key, ordinals)| !ordinals.is_empty() && live.contains(key))
                        .map(|(key, _)| *key)
                        .collect()
                })
                .unwrap_or_default()
        })
        .collect();
    namings.sort();
    assert_eq!(
        namings,
        vec![vec![], vec![stuck_proof.key]],
        "precondition: one shape names only the stuck key, the other names nobody"
    );
    harness.owner.adapter_mut().stream_broken = false;
    let key = stuck_proof.key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(true),
        "the scoped void applies"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    assert!(
        harness.owner.adapter().image_tainted_for_test(image),
        "the unclaimed abandonment taints its image"
    );
    assert!(
        !harness.owner.adapter().proof_refused_for_test(stuck_proof),
        "taint precedence refuses not even the named stuck key"
    );
    assert!(
        !harness
            .owner
            .adapter()
            .proof_refused_for_test(sibling_proof),
        "the unclaimed sibling stays unrefused"
    );
}

/// Attest `n` distinct live keys on the default image through
/// genuine admissions (one fixture per key: distinct native
/// domains share the image). Fixtures stay alive for the test;
/// proofs are in attestation order. No seal runs between
/// attestations, so no key converts and the image-sealed arm
/// stays quiet.
fn attest_image_keys(
    harness: &mut OwnerHarness,
    n: usize,
) -> (Vec<JournalDomainProof>, Vec<AttestationFixture>) {
    let mut proofs = Vec::with_capacity(n);
    let mut fixtures = Vec::with_capacity(n);
    for _ in 0..n {
        let mut fixture = AttestationFixture::new(image_default());
        let admitted = fixture.admit_session_function(SESSION, "C_CreateObject");
        let proof = harness
            .owner
            .adapter_mut()
            .attest_key(&admitted)
            .expect("key attests");
        fixtures.push(fixture);
        proofs.push(proof);
    }
    let mut keys: Vec<JournalDomainKey> = proofs.iter().map(|proof| proof.key).collect();
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), n, "every attestation mints a distinct key");
    (proofs, fixtures)
}

#[test]
fn scoped_preserve_basis_builds_one_key_per_credit() {
    // Fix7 machine twin (Codex fix4 finding 1): 65 live keys
    // share one image with a single unclaimed mutating
    // abandonment. The scoped void must build the preservation
    // liveness basis one key per recovery credit -- never
    // snapshotting all 65 in one unit -- then taint the image
    // with no key refused.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::{JointVoidScope, RecoveryProgress};

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let image = (COOKIE, EXEC);
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 65);
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, image);
    assert_eq!(
        harness.ingest(&abandon),
        JournalDisposition::AbandonStaged,
        "the collision abandonment stages"
    );
    for proof in &proofs {
        assert!(
            harness.owner.adapter().key_is_live(proof.key),
            "precondition: every key is live before the void"
        );
    }
    assert_eq!(
        harness.owner.adapter().live_keys_for_image(image).len(),
        65,
        "precondition: one image holds 65 live keys"
    );
    harness.owner.adapter_mut().stream_broken = false;
    let key = proofs[0].key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    let mut calls = 0u64;
    let mut prev_built = 0usize;
    let mut saw_partial = false;
    let voided = loop {
        let mut budget = 1usize;
        let progress = harness
            .owner
            .void_ingest_break_bounded(&mut budget)
            .expect("the bounded void never refuses its own budget");
        calls += 1;
        // The terminal poll retires the recovery, so per-poll
        // growth pins only while it stands.
        if progress == RecoveryProgress::Yielded {
            let (built, done) = harness
                .owner
                .adapter()
                .preserve_basis_progress_for_test(image);
            assert!(
                built >= prev_built,
                "the basis never shrinks ({prev_built} -> {built})"
            );
            assert!(
                built - prev_built <= 1,
                "one credit builds at most one basis key ({prev_built} -> {built})"
            );
            saw_partial |= built > 0 && !done;
            prev_built = built;
        }
        assert!(calls < 10_000, "the bounded void always terminates");
        match progress {
            RecoveryProgress::Done(voided) => break voided,
            RecoveryProgress::Yielded => {}
        }
    };
    assert!(voided, "the scoped void applies");
    assert_eq!(prev_built, 65, "the basis completes before the void lands");
    assert!(
        saw_partial,
        "the 65-key basis builds incrementally across credits"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    assert!(
        harness.owner.adapter().image_tainted_for_test(image),
        "the unclaimed abandonment taints its image"
    );
    for proof in &proofs {
        assert!(
            !harness.owner.adapter().proof_refused_for_test(*proof),
            "taint precedence refuses no key"
        );
    }
    assert!(
        harness.owner.adapter().open.is_empty(),
        "the drained image keeps no opens"
    );
}

#[test]
fn scoped_taint_overflow_marks_one_key_per_credit_with_immediate_refusal() {
    // Fix7 machine twin (Codex fix4 finding 1): with the taint
    // set already full, tainting a 65-key image must publish
    // the irreversible image refusal first and then mark keys
    // one per recovery credit. A healthy second image keeps
    // custody throughout.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::{JointVoidScope, RecoveryProgress};

    let limits = JournalLimits {
        image_sightings: 2,
        ..JournalLimits::policy()
    };
    let mut harness = OwnerHarness::new_with_limits(image_default(), limits);
    let create = function_id("C_CreateObject");
    let image = (COOKIE, EXEC);
    let healthy = (COOKIE + 20, EXEC);
    let (proofs, mut fixtures) = attest_image_keys(&mut harness, 65);
    let mut healthy_fixture = AttestationFixture::new(ImageIdentity {
        task_cookie: healthy.0,
        exec_id: healthy.1,
    });
    let healthy_admitted = healthy_fixture.admit_session_function(SESSION, "C_CreateObject");
    let healthy_proof = harness
        .owner
        .adapter_mut()
        .attest_key(&healthy_admitted)
        .expect("healthy key attests");
    fixtures.push(healthy_fixture);
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, image);
    assert_eq!(
        harness.ingest(&abandon),
        JournalDisposition::AbandonStaged,
        "the collision abandonment stages"
    );
    let healthy_begin = begin_bytes_image(2, 1, create, 0, healthy);
    assert_eq!(
        harness.ingest(&healthy_begin),
        JournalDisposition::BeginAdmitted,
        "the healthy image stages its own call"
    );
    harness
        .owner
        .adapter_mut()
        .taint_image_for_test((COOKIE + 10, EXEC));
    harness
        .owner
        .adapter_mut()
        .taint_image_for_test((COOKIE + 11, EXEC));
    assert_eq!(
        harness.owner.adapter().tainted_images.len(),
        2,
        "precondition: the taint set is full before the void"
    );
    assert!(
        !harness.owner.adapter().image_tainted_for_test(image),
        "precondition: the 65-key image is untainted before the void"
    );
    harness.owner.adapter_mut().stream_broken = false;
    let key = proofs[0].key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    let marked = |harness: &OwnerHarness| {
        harness
            .owner
            .adapter()
            .keys
            .iter()
            .filter(|(key, state)| (key.cookie, key.exec) == image && state.tainted)
            .count()
    };
    let mut calls = 0u64;
    let mut prev_built = 0usize;
    let mut prev_marked = 0usize;
    let mut refused_at: Option<u64> = None;
    let mut marked_at_refusal = 0usize;
    let voided = loop {
        let mut budget = 1usize;
        let progress = harness
            .owner
            .void_ingest_break_bounded(&mut budget)
            .expect("the bounded void never refuses its own budget");
        calls += 1;
        // The terminal poll retires the recovery, so per-poll
        // growth pins only while it stands.
        if progress == RecoveryProgress::Yielded {
            let (built, _) = harness
                .owner
                .adapter()
                .preserve_basis_progress_for_test(image);
            assert!(
                built >= prev_built && built - prev_built <= 1,
                "one credit builds at most one basis key ({prev_built} -> {built})"
            );
            prev_built = built;
            let now_marked = marked(&harness);
            assert!(
                now_marked >= prev_marked && now_marked - prev_marked <= 1,
                "one credit marks at most one overflow key ({prev_marked} -> {now_marked})"
            );
            prev_marked = now_marked;
            if refused_at.is_none() && harness.owner.adapter().image_tainted_for_test(image) {
                refused_at = Some(calls);
                marked_at_refusal = now_marked;
            }
        }
        assert!(calls < 10_000, "the bounded void always terminates");
        match progress {
            RecoveryProgress::Done(voided) => break voided,
            RecoveryProgress::Yielded => {}
        }
    };
    assert!(voided, "the scoped void applies");
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    let refused_at = refused_at.expect("the overflow publishes its refusal");
    assert_eq!(prev_built, 65, "the basis completes before the void lands");
    assert!(
        marked_at_refusal <= 1,
        "the refusal lands before the marks (poll {refused_at} marked {marked_at_refusal})"
    );
    assert_eq!(
        marked(&harness),
        65,
        "every overflowed key is eventually marked"
    );
    for proof in &proofs {
        assert!(
            !harness.owner.adapter().proof_refused_for_test(*proof),
            "taint precedence refuses no key"
        );
    }
    assert!(
        harness.owner.adapter().key_is_live(healthy_proof.key),
        "the healthy image keeps a live key"
    );
    assert!(
        !harness.owner.adapter().image_tainted_for_test(healthy),
        "the healthy image stays untainted"
    );
    assert!(
        harness.owner.adapter().open.contains_key(&(2, 1)),
        "the healthy image keeps its staged call"
    );
}

/// Drive one owner void to completion under `per_poll` credits,
/// asserting no poll charges model rows past its credit. Returns the
/// poll count and the per-poll model row maximum.
fn drive_void_counting_model_rows(harness: &mut OwnerHarness, per_poll: usize) -> (usize, usize) {
    use super::joint_driver::RecoveryProgress;
    let mut polls = 0usize;
    let mut max_rows = 0usize;
    loop {
        let before = harness.owner.model().test_retire_units();
        let mut budget = per_poll;
        let progress = harness
            .owner
            .void_ingest_break_bounded(&mut budget)
            .expect("the bounded void never refuses its own budget");
        let rows = harness.owner.model().test_retire_units() - before;
        assert!(
            rows <= per_poll,
            "a poll retires at most its credit of model rows"
        );
        max_rows = max_rows.max(rows);
        polls += 1;
        assert!(polls < 100_000, "the bounded void always terminates");
        if let RecoveryProgress::Done(voided) = progress {
            assert!(voided, "the void applies");
            return (polls, max_rows);
        }
    }
}

/// I3, stream fence: one registered key holding 97 model sessions,
/// views and tickets. The stream fence publishes the key's fence and
/// then retires its model rows one leaf unit each across credits,
/// never the whole domain under the key's single unit, and still
/// delivers every retirement effect in the failure.
#[test]
fn stream_fence_retires_one_keys_model_rows_per_credit() {
    let mut harness = OwnerHarness::new(image_default());
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 1);
    let proof = proofs[0];
    harness
        .owner
        .model_mut()
        .populate_domain_rows_for_test(proof.domain(), 97);
    harness
        .owner
        .adapter_mut()
        .keys
        .edit()
        .get_mut(&proof.key)
        .expect("attested key")
        .model_registered = true;
    harness.owner.adapter_mut().break_stream_for_test();
    let (polls, max_rows) = drive_void_counting_model_rows(&mut harness, 64);
    assert!(polls > 1, "97 model rows never retire under one credit");
    assert!(max_rows > 1, "the rows really ran through the cursor");
    let failure = harness
        .owner
        .pending_void_for_test()
        .expect("the void carries its failure");
    let ended = failure
        .effects
        .effects
        .iter()
        .filter(|effect| matches!(effect, ObjectEffect::SessionEnded { .. }))
        .count();
    let retired = failure
        .effects
        .effects
        .iter()
        .filter(|effect| matches!(effect, ObjectEffect::Retired { .. }))
        .count();
    assert_eq!(
        (ended, retired),
        (97, 97),
        "every row's retirement publishes"
    );
}

/// I3, preserve doom: the same 97-row registered key doomed by an
/// unbounded mutating abandonment during a stream void. Its refusal
/// publishes first; its model rows then retire across credits.
#[test]
fn stream_doom_retires_one_keys_model_rows_per_credit() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;
    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 1);
    let proof = proofs[0];
    harness
        .owner
        .model_mut()
        .populate_domain_rows_for_test(proof.domain(), 97);
    harness
        .owner
        .adapter_mut()
        .keys
        .edit()
        .get_mut(&proof.key)
        .expect("attested key")
        .model_registered = true;
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(harness.ingest(&abandon), JournalDisposition::AbandonStaged);
    harness.owner.adapter_mut().break_stream_for_test();
    let (polls, _) = drive_void_counting_model_rows(&mut harness, 64);
    assert!(polls > 2, "doom plus fence rows span several credits");
    assert!(
        harness.owner.adapter().proof_refused_for_test(proof)
            || harness
                .owner
                .adapter()
                .image_tainted_for_test((COOKIE, EXEC)),
        "the abandonment's refusal sticks"
    );
    assert_eq!(harness.owner.model().project().usage.pending_calls, 0);
}

/// I3, unlocalized raw refusal: one registered key holding 97 model
/// rows. The disposal decision publishes the invalidation and the
/// refusal plan only; the Idle void driver then refuses the key and
/// retires its rows one leaf unit each across credits, and the
/// finished result (every row's retirement plus the all-key scope)
/// waits for the negative frame that carries the raw failure.
/// Site twin (disposed raw, localized): an image that already
/// carries fenced quarantine evidence becomes permanently tainted
/// when disposed raw content refuses it, so a void past the old
/// fence lifts nothing.
#[test]
fn localized_raw_refusal_permanentizes_a_fenced_taint() {
    let mut harness = OwnerHarness::new(image_default());
    let image = (0x5151, 0x5252);
    harness
        .owner
        .adapter_mut()
        .note_image_taint_at(image, Some(3));
    assert_eq!(
        harness.owner.adapter().taint_evidence_for_test(image),
        Some(Some(3))
    );
    {
        let (adapter, model) = harness.owner.parts();
        let _ = adapter.refuse_disposed_raw_deferred(
            model,
            std::iter::once(image),
            false,
            JournalGap::Malformed,
        );
    }
    let adapter = harness.owner.adapter_mut();
    assert_eq!(
        adapter.taint_evidence_for_test(image),
        Some(None),
        "disposed raw content is unknown effects: permanent"
    );
    *adapter.voided_through.edit() = 1_000;
    assert!(!adapter.taint_lifts_at_fence_for_test(image));
    assert!(!adapter.lift_fenced_image_taint(image));
    assert!(adapter.is_tainted(image));
}

#[test]
fn unlocalized_raw_refusal_retires_rows_per_credit() {
    use super::joint_driver::RecoveryProgress;
    let mut harness = OwnerHarness::new(image_default());
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 1);
    let proof = proofs[0];
    harness
        .owner
        .model_mut()
        .populate_domain_rows_for_test(proof.domain(), 97);
    harness
        .owner
        .adapter_mut()
        .keys
        .edit()
        .get_mut(&proof.key)
        .expect("attested key")
        .model_registered = true;
    let before = harness.owner.model().test_retire_units();
    let failure = {
        let (adapter, model) = harness.owner.parts();
        adapter.refuse_disposed_raw_deferred(model, std::iter::empty(), true, JournalGap::Malformed)
    };
    let inline = harness.owner.model().test_retire_units() - before;
    assert!(
        inline <= SCOPED_RECOVERY_SLICE,
        "the disposal decision runs at most one credit inline ({inline} rows)"
    );
    assert!(harness.owner.adapter().invalidated_for_test());
    assert!(failure.effects.effects.is_empty());
    let mut polls = 0usize;
    loop {
        let rows = harness.owner.model().test_retire_units();
        let mut budget = 64usize;
        let progress = harness
            .owner
            .void_ingest_break_bounded(&mut budget)
            .expect("the bounded driver never refuses its own budget");
        let rows = harness.owner.model().test_retire_units() - rows;
        assert!(rows <= 64, "a poll retires at most its credit of rows");
        polls += 1;
        assert!(polls < 10_000, "the deferred refusal always terminates");
        if progress != RecoveryProgress::Yielded {
            break;
        }
    }
    assert!(polls > 1, "97 model rows never retire under one credit");
    assert!(!harness.owner.adapter().rejection_pending());
    assert!(harness.owner.adapter().proof_refused_for_test(proof));
    let ticket = harness
        .owner
        .adapter_mut()
        .take_raw_rejection()
        .expect("the raw refusal's ticket waits for its frame");
    let done = harness
        .owner
        .adapter_mut()
        .take_rejection(ticket)
        .expect("finished");
    let mut failure = failure;
    failure.fill_rejection(done);
    assert!(failure.affects_proof_for_test(&proof));
    assert!(
        failure.effects.effects.len() >= 97,
        "every row's retirement rides the raw failure"
    );
}

/// A stream break that aborts a scoped watchdog void mid-rows keeps
/// the effects the scoped void already applied: they ride the stream
/// void's failure with the rest, so each of the key's 97 sessions
/// ends exactly once in what the consumers receive.
#[test]
fn stream_break_carries_aborted_scoped_void_effects() {
    use super::joint_driver::RecoveryProgress;
    let mut harness = OwnerHarness::new(image_default());
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 1);
    let proof = proofs[0];
    harness
        .owner
        .model_mut()
        .populate_domain_rows_for_test(proof.domain(), 97);
    harness
        .owner
        .adapter_mut()
        .keys
        .edit()
        .get_mut(&proof.key)
        .expect("attested key")
        .model_registered = true;
    let key = proof.key;
    harness.owner.adapter_mut().break_scoped_for_watchdog(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    let before = harness.owner.model().test_retire_units();
    let mut polls = 0usize;
    while harness.owner.model().test_retire_units() == before {
        let mut budget = 8usize;
        assert_eq!(
            harness.owner.void_ingest_break_bounded(&mut budget),
            Ok(RecoveryProgress::Yielded),
            "97 rows never finish under small credits"
        );
        polls += 1;
        assert!(polls < 1_000);
    }
    assert!(
        harness
            .owner
            .adapter()
            .scoped_recovery_progress_for_test()
            .is_some(),
        "the scoped void is mid-rows"
    );
    harness.owner.adapter_mut().break_stream_for_test();
    let (_, _) = drive_void_counting_model_rows(&mut harness, 64);
    let failure = harness
        .owner
        .pending_void_for_test()
        .expect("the stream void carries its failure");
    let ended = failure
        .effects
        .effects
        .iter()
        .filter(|effect| matches!(effect, ObjectEffect::SessionEnded { .. }))
        .count();
    assert_eq!(ended, 97, "every session's end reaches the consumers once");
    let retired = failure
        .effects
        .effects
        .iter()
        .filter(|effect| matches!(effect, ObjectEffect::Retired { .. }))
        .count();
    assert_eq!(
        retired, 97,
        "every view retirement, including those the aborted scoped void \
             gathered, reaches the consumers once"
    );
}

#[test]
fn stream_break_refused_reservation_keeps_partial_scoped_void_for_retry() {
    // A stream break that cannot reserve its storage yet must leave
    // the aborted scoped void (its standing retirement and the
    // effects it already applied) in place: the retry after the
    // pool frees publishes every view retirement and session end
    // exactly once.
    use super::joint_driver::RecoveryProgress;
    let mut harness = OwnerHarness::new(image_default());
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 1);
    let proof = proofs[0];
    harness
        .owner
        .model_mut()
        .populate_domain_rows_for_test(proof.domain(), 97);
    harness
        .owner
        .adapter_mut()
        .keys
        .edit()
        .get_mut(&proof.key)
        .expect("attested key")
        .model_registered = true;
    let key = proof.key;
    harness.owner.adapter_mut().break_scoped_for_watchdog(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    let before = harness.owner.model().test_retire_units();
    let mut polls = 0usize;
    while harness.owner.model().test_retire_units() == before {
        let mut budget = 8usize;
        assert_eq!(
            harness.owner.void_ingest_break_bounded(&mut budget),
            Ok(RecoveryProgress::Yielded),
            "97 rows never finish under small credits"
        );
        polls += 1;
        assert!(polls < 1_000);
    }
    harness.owner.adapter_mut().break_stream_for_test();
    let snapshot = harness.pool.snapshot();
    harness.pool.reference_set_limit(snapshot.charged_bytes);
    let mut budget = 64usize;
    assert!(
        matches!(
            harness.owner.void_ingest_break_bounded(&mut budget),
            Err(super::joint_driver::RawQuantumRefusal::Resource(_))
        ),
        "the stream takeover refuses while the pool is full"
    );
    assert!(
        harness
            .owner
            .adapter()
            .scoped_recovery_progress_for_test()
            .is_some(),
        "a refused takeover keeps the aborted scoped void"
    );
    harness.pool.reference_set_limit(snapshot.limit_bytes);
    let (_, _) = drive_void_counting_model_rows(&mut harness, 64);
    let failure = harness
        .owner
        .pending_void_for_test()
        .expect("the stream void carries its failure");
    let count = |want: fn(&ObjectEffect) -> bool| {
        failure.effects.effects.iter().filter(|e| want(e)).count()
    };
    assert_eq!(
        count(|e| matches!(e, ObjectEffect::Retired { .. })),
        97,
        "every view retirement reaches the consumers once after the retry"
    );
    assert_eq!(
        count(|e| matches!(e, ObjectEffect::SessionEnded { .. })),
        97,
        "every session end reaches the consumers once after the retry"
    );
}

#[test]
fn stream_takeover_credits_the_aborted_scoped_lease_it_replaces() {
    // The pool fits the stream void once the aborted scoped void's
    // own lease is credited, but not both leases at once: the
    // takeover must progress at this limit (no repeated refusal),
    // carry every applied effect exactly once and leave the pool
    // charged with the stream void's lease alone.
    use super::joint_driver::RecoveryProgress;
    let mut harness = OwnerHarness::new(image_default());
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 1);
    let proof = proofs[0];
    harness
        .owner
        .model_mut()
        .populate_domain_rows_for_test(proof.domain(), 97);
    harness
        .owner
        .adapter_mut()
        .keys
        .edit()
        .get_mut(&proof.key)
        .expect("attested key")
        .model_registered = true;
    let key = proof.key;
    harness.owner.adapter_mut().break_scoped_for_watchdog(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    let before = harness.owner.model().test_retire_units();
    let mut polls = 0usize;
    while harness.owner.model().test_retire_units() == before {
        let mut budget = 8usize;
        assert_eq!(
            harness.owner.void_ingest_break_bounded(&mut budget),
            Ok(RecoveryProgress::Yielded),
            "97 rows never finish under small credits"
        );
        polls += 1;
        assert!(polls < 1_000);
    }
    harness.owner.adapter_mut().break_stream_for_test();
    let (held, carried) = {
        let aborted = harness
            .owner
            .adapter()
            .scoped_recovery
            .as_ref()
            .expect("the scoped void is mid-rows");
        assert!(aborted.lease.is_some(), "the scoped void holds its lease");
        (aborted.bytes, aborted.effects.effects.len())
    };
    let needed = super::joint_audit::raw_disposition_storage_bound(
        harness.owner.adapter(),
        harness.owner.model(),
    )
    .expect("bounded")
        + carried * 2 * size_of::<ObjectEffect>();
    let snapshot = harness.pool.snapshot();
    let others = snapshot.charged_bytes - held;
    harness.pool.reference_set_limit(others + held.max(needed));
    let mut budget = 64usize;
    assert!(
        harness.owner.void_ingest_break_bounded(&mut budget).is_ok(),
        "the replacement fits once the held lease is credited"
    );
    let (_, _) = drive_void_counting_model_rows(&mut harness, 64);
    let failure = harness
        .owner
        .pending_void_for_test()
        .expect("the stream void carries its failure");
    let count = |want: fn(&ObjectEffect) -> bool| {
        failure.effects.effects.iter().filter(|e| want(e)).count()
    };
    assert_eq!(count(|e| matches!(e, ObjectEffect::Retired { .. })), 97);
    assert_eq!(
        count(|e| matches!(e, ObjectEffect::SessionEnded { .. })),
        97
    );
    assert_eq!(harness.owner.pending_void_bytes_for_test(), Some(needed));
    assert!(
        harness.owner.pending_void_lease_is_exactly_for_test(needed),
        "the stream void holds exactly its own bound, no leftover of the old lease"
    );
}

/// A preservation basis that completes on the slice's last unit
/// leaves nothing for the decision: the slice yields and the doom
/// lands on later credit, never debiting below zero. One staged
/// mutating abandonment on one registered key, one-unit polls.
#[test]
fn stream_doom_preserve_yields_when_basis_spends_the_last_unit() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;
    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 1);
    let proof = proofs[0];
    harness
        .owner
        .adapter_mut()
        .keys
        .edit()
        .get_mut(&proof.key)
        .expect("attested key")
        .model_registered = true;
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(harness.ingest(&abandon), JournalDisposition::AbandonStaged);
    harness.owner.adapter_mut().break_stream_for_test();
    let (polls, _) = drive_void_counting_model_rows(&mut harness, 1);
    assert!(polls > 3, "one-unit polls span the recovery");
    assert!(
        harness.owner.adapter().proof_refused_for_test(proof),
        "the gated doom completes on later credit"
    );
}

/// Debit before read on a claim-dependent preservation decision: an
/// effect-free unbounded abandonment with one neutral queued claim.
/// No poll reads more journal leaves (entries, claims) than the units
/// it debited; the neutral return still disposes per call.
#[test]
fn scoped_preserve_never_reads_a_queued_claim_before_paying() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::RecoveryProgress;
    let mut harness = OwnerHarness::new(image_default());
    let getattr = function_id("C_GetAttributeValue");
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 1);
    let key = proofs[0].key;
    let begin = begin_bytes(1, 1, getattr, 0);
    assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(harness.ingest(&abandon), JournalDisposition::AbandonStaged);
    {
        let adapter = harness.owner.adapter_mut();
        let staged = adapter.open.values().next().expect("one open").begin;
        let claim = keepup_claim_for_begin(&staged, staged.session_word());
        adapter
            .claims
            .edit()
            .entry(identity_of_begin(&staged))
            .or_default()
            .entry(key)
            .or_default()
            .push_back(claim);
        adapter.claim_counts += 1;
    }
    harness.owner.adapter_mut().break_scoped_for_watchdog(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    let mut polls = 0usize;
    loop {
        // One-unit polls first (a claim decision cannot start inside
        // them), then full credits to finish.
        let per_poll = if polls < 64 { 1 } else { SCOPED_RECOVERY_SLICE };
        let before = harness.owner.adapter().leaf_visits_for_test();
        let mut budget = per_poll;
        let progress = harness
            .owner
            .void_ingest_break_bounded(&mut budget)
            .expect("the bounded void never refuses its own budget");
        let visits = harness.owner.adapter().leaf_visits_for_test() - before;
        assert!(
            visits <= per_poll - budget,
            "poll {polls}: {visits} journal leaves read under {} units",
            per_poll - budget
        );
        polls += 1;
        assert!(polls < 10_000, "the bounded void always terminates");
        if let RecoveryProgress::Done(_) = progress {
            break;
        }
    }
    assert!(
        !harness.owner.adapter().keys[&key].refused,
        "a neutral queued return disposes the abandoned read per call"
    );
}

/// I3, localized raw refusal: one tainted image's 98 staged rows and
/// one registered key holding 97 model rows. The deciding call visits
/// at most one credit of journal rows; the rest of the refusal (keys,
/// rows, refused begins, claims, model rows) runs per credit under
/// the Idle driver, and the filled failure keeps every effect and the
/// exact affected scope.
#[test]
fn localized_raw_refusal_visits_journal_rows_per_credit() {
    use super::joint_driver::RecoveryProgress;
    let mut harness = OwnerHarness::new(image_default());
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 1);
    let proof = proofs[0];
    let create = function_id("C_CreateObject");
    assert_eq!(
        harness.ingest(&begin_bytes(1, 1, create, 0)),
        JournalDisposition::BeginAdmitted
    );
    harness
        .owner
        .adapter_mut()
        .populate_foreign_open_rows_for_test(97);
    let foreign = (COOKIE ^ 0x5eed_0000, EXEC);
    harness
        .owner
        .model_mut()
        .populate_domain_rows_for_test(proof.domain(), 97);
    harness
        .owner
        .adapter_mut()
        .keys
        .edit()
        .get_mut(&proof.key)
        .expect("attested key")
        .model_registered = true;
    let before = harness.owner.adapter().leaf_visits_for_test();
    let mut failure = {
        let (adapter, model) = harness.owner.parts();
        adapter.refuse_disposed_raw_deferred(
            model,
            [foreign, (COOKIE, EXEC)].into_iter(),
            false,
            JournalGap::Malformed,
        )
    };
    let inline = harness.owner.adapter().leaf_visits_for_test() - before;
    assert!(
        inline <= SCOPED_RECOVERY_SLICE,
        "the refusal decision visits at most one credit of journal rows ({inline})"
    );
    let mut polls = 0usize;
    loop {
        let before = harness.owner.adapter().leaf_visits_for_test();
        let mut budget = SCOPED_RECOVERY_SLICE;
        let progress = harness
            .owner
            .void_ingest_break_bounded(&mut budget)
            .expect("the bounded driver never refuses its own budget");
        let visits = harness.owner.adapter().leaf_visits_for_test() - before;
        assert!(
            visits <= SCOPED_RECOVERY_SLICE - budget,
            "poll {polls}: {visits} journal leaves under {} units",
            SCOPED_RECOVERY_SLICE - budget
        );
        polls += 1;
        assert!(polls < 1_000, "the bounded refusal terminates");
        if progress != RecoveryProgress::Yielded {
            break;
        }
    }
    if let Some(ticket) = harness.owner.adapter_mut().take_raw_rejection()
        && let Some(done) = harness.owner.adapter_mut().take_rejection(ticket)
    {
        failure.fill_rejection(done);
    }
    let adapter = harness.owner.adapter();
    assert!(adapter.keys[&proof.key].refused, "the tainted key refuses");
    assert!(
        adapter
            .open
            .values()
            .all(|entry| !adapter.is_tainted(entry.image)),
        "every tainted image's staged row drops"
    );
    assert!(
        failure.affects_domain(proof.domain()),
        "the scope keeps the key"
    );
    let ended = failure
        .effects
        .effects
        .iter()
        .filter(|effect| matches!(effect, ObjectEffect::SessionEnded { .. }))
        .count();
    assert_eq!(ended, 97, "every model session's end reaches the failure");
}

#[test]
fn stream_void_preserves_one_key_per_credit() {
    // Fix7 machine twin (Codex fix4 finding 1, batch path): a
    // stream void over 65 live keys with one unclaimed mutating
    // abandonment must slice across credits -- one key per poll
    // through preservation -- instead of deciding synchronously,
    // and still fence every key, drain every open, invalidate
    // the stream and scope the failure to every domain.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::{JointVoidScope, RecoveryProgress};

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let image = (COOKIE, EXEC);
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 65);
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, image);
    assert_eq!(
        harness.ingest(&abandon),
        JournalDisposition::AbandonStaged,
        "the collision abandonment stages"
    );
    let upper = harness.owner.adapter().consumed_through_for_test();
    harness.owner.adapter_mut().break_stream_for_test();
    let mut calls = 0u64;
    let mut prev_built = 0usize;
    let voided = loop {
        let mut budget = 1usize;
        let progress = harness
            .owner
            .void_ingest_break_bounded(&mut budget)
            .expect("the bounded void never refuses its own budget");
        calls += 1;
        if calls == 1 {
            assert_eq!(
                progress,
                RecoveryProgress::Yielded,
                "one credit never decides a 65-key stream void at once"
            );
        }
        // The terminal poll retires the recovery, so per-poll
        // growth pins only while it stands.
        if progress == RecoveryProgress::Yielded {
            let (built, _) = harness
                .owner
                .adapter()
                .preserve_basis_progress_for_test(image);
            assert!(
                built >= prev_built && built - prev_built <= 1,
                "one credit builds at most one basis key ({prev_built} -> {built})"
            );
            prev_built = built;
        }
        assert!(calls < 10_000, "the bounded void always terminates");
        match progress {
            RecoveryProgress::Done(voided) => break voided,
            RecoveryProgress::Yielded => {}
        }
    };
    assert!(voided, "the stream void applies");
    assert_eq!(prev_built, 65, "the basis completes before the void lands");
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Stream),
        "the probe takes the stream branch"
    );
    assert!(
        harness.owner.adapter().image_tainted_for_test(image),
        "the unclaimed abandonment taints its image"
    );
    for proof in &proofs {
        assert!(
            !harness.owner.adapter().proof_refused_for_test(*proof),
            "taint precedence refuses no key"
        );
        assert_eq!(
            harness
                .owner
                .adapter()
                .keys
                .get(&proof.key)
                .expect("fenced key")
                .void_fence,
            upper,
            "the stream void fences every key"
        );
    }
    assert!(
        harness.owner.adapter().open.is_empty(),
        "the stream void drains every open"
    );
    assert!(
        harness.owner.adapter().invalidated_for_test(),
        "the stream void invalidates the stream"
    );
    assert_eq!(
        harness.owner.adapter().voided_through_for_test(),
        upper,
        "the stream void records its fence"
    );
    match &harness
        .owner
        .pending_void_for_test()
        .expect("the void carries its failure")
        .scope
    {
        SealFailureScope::AffectedDomains(domains) => assert_eq!(
            domains.len(),
            proofs.len(),
            "the stream failure scopes every domain"
        ),
        scope => panic!("the stream failure scopes every domain, got {scope:?}"),
    }
}

#[test]
fn seal_barrier_clear_can_consume_its_whole_reserve() {
    // 63 attested opens plus one capacity-refused BEGIN clear
    // with zero units left: the refused phase completes exactly
    // at its last member instead of yielding. One fewer open
    // leaves one unit. The watchdog must give the park phase
    // its own turn past such a scan instead of rescanning.
    for (opens, remainder) in [(63usize, 0usize), (62usize, 1usize)] {
        let mut scene = Scene::new_with_limits(
            image_default(),
            JournalLimits {
                open_calls: opens,
                thread_floors: 512,
                refused_begins: 8,
                domain_keys: 8,
                image_sightings: 8,
            },
        );
        let create = function_id("C_CreateObject");
        scene.attest();
        for thread in 1..=opens as u64 {
            let begin = begin_bytes(thread, 1, create, 0);
            assert_eq!(
                scene.ingest(&begin),
                JournalDisposition::BeginAdmitted,
                "{opens} opens: begin {thread} admits"
            );
        }
        let capped = begin_bytes(opens as u64 + 1, 1, create, 0);
        assert_eq!(
            scene.ingest(&capped),
            JournalDisposition::BeginRefusedCapacity,
            "{opens} opens: one more begin refuses on capacity"
        );
        assert!(
            !scene.adapter.has_seal_barrier(),
            "{opens} opens: attested staging bars nothing (control)"
        );
        let mut budget = SCOPED_RECOVERY_SLICE;
        assert_eq!(budget, 64, "the watchdog reserve is one slice");
        let check = scene.adapter.has_seal_barrier_bounded(&mut budget);
        assert_eq!(check, BarrierCheck::Clear, "{opens} opens: the scan clears");
        assert_eq!(
            budget, remainder,
            "{opens} opens: the clear leaves exactly its remainder"
        );
    }
}

#[test]
fn scoped_taint_removal_charges_each_entry_once() {
    // 75 charged opens on one unbound image, one with a staged
    // collision abandonment. Every one-unit recovery slice drops
    // at most one open: no single unit may shed the whole
    // census. At completion every dropped open recorded its
    // absence, every H8 charge refunded, and the image tainted.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::RecoveryProgress;

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let image = (COOKIE + 9, EXEC);
    for thread in 1..=75u64 {
        let begin = begin_bytes_image(thread, 1, create, 0, image);
        assert_eq!(
            harness.ingest(&begin),
            JournalDisposition::BeginAdmitted,
            "open {thread} admits"
        );
    }
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, image);
    assert_eq!(
        harness.ingest(&abandon),
        JournalDisposition::AbandonStaged,
        "the collision abandonment stages"
    );
    assert_eq!(harness.owner.adapter().open.len(), 75);
    harness.owner.adapter_mut().stream_broken = false;
    harness.owner.break_scoped_after_running_abandon(&[]);
    let mut calls = 0u64;
    let voided = loop {
        let before = harness.owner.adapter().open.len();
        let mut budget = 1usize;
        let progress = harness
            .owner
            .void_ingest_break_bounded(&mut budget)
            .expect("the bounded void never refuses its own budget");
        calls += 1;
        let after = harness.owner.adapter().open.len();
        assert!(
            before - after <= 1,
            "one recovery unit drops at most one open ({before} -> {after})"
        );
        assert!(calls < 10_000, "the bounded void always terminates");
        match progress {
            RecoveryProgress::Done(voided) => break voided,
            RecoveryProgress::Yielded => {}
        }
    };
    assert!(voided, "the scoped void applies");
    assert!(
        harness.owner.adapter().open.is_empty(),
        "every affected open is removed"
    );
    assert_eq!(
        harness.owner.adapter().derived_absent.len(),
        75,
        "every dropped open records its absence"
    );
    assert_eq!(
        harness.owner.adapter().ledger().charged_bytes(),
        0,
        "every H8 charge refunds"
    );
    assert!(
        harness.owner.adapter().image_tainted_for_test(image),
        "the unaccounted abandonment taints its image"
    );
}

#[test]
fn scoped_void_runs_bounded_and_resumes_across_yields() {
    // A scoped void over 75 unbound opens advances in bounded
    // slices through the budget: tiny budgets yield with partial
    // progress (recovery persists), resuming completes with every
    // entry wiped exactly once (ledger census exact, no barrier,
    // scoped scope recorded once). One unbounded call must never
    // drain the whole census.
    use super::joint_driver::{JointVoidScope, RecoveryProgress};

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    for i in 0..75u64 {
        let image = (COOKIE + 100 + i, EXEC);
        let begin = begin_bytes_image(1 + i, 1, create, 0, image);
        harness.ingest(&begin);
    }
    assert_eq!(
        harness.owner.adapter().open.len(),
        75,
        "all barrier opens stage"
    );
    let h8_before = harness.owner.ledger().census();
    assert_eq!(h8_before, 75, "each open charges one H8 role");
    assert!(
        harness.owner.adapter().has_seal_barrier(),
        "the unbound opens bar seals before the void"
    );
    harness.owner.adapter_mut().stream_broken = false;
    harness.owner.break_scoped_after_running_abandon(&[]);
    // Tiny budgets yield with partial, persisting progress: the
    // first slice classifies (nothing wiped yet), later slices
    // wipe. Recovery persists across the yield boundary (the
    // stop-interleave resume point).
    let mut budget = 10usize;
    assert_eq!(
        harness.owner.void_ingest_break_bounded(&mut budget),
        Ok(RecoveryProgress::Yielded),
        "a 10-unit budget cannot drain 75 opens at once"
    );
    assert_eq!(budget, 0, "the slice charges its whole budget");
    let progress = harness
        .owner
        .adapter()
        .scoped_recovery_progress_for_test()
        .expect("recovery persists across the yield");
    assert_eq!(
        progress.0, "classify-open",
        "the first slice is still classifying"
    );
    assert_eq!(
        harness.owner.adapter().open.len(),
        75,
        "classification wipes nothing"
    );
    // Resume to completion through small budgets: every call
    // either yields or finishes, custody stays exact throughout,
    // and the void lands exactly once.
    let mut calls = 1u64;
    let done = loop {
        let mut budget = 10usize;
        calls += 1;
        match harness.owner.void_ingest_break_bounded(&mut budget) {
            Ok(RecoveryProgress::Yielded) => {
                assert!(
                    harness
                        .owner
                        .adapter()
                        .scoped_recovery_progress_for_test()
                        .is_some(),
                    "recovery persists across every yield"
                );
            }
            Ok(RecoveryProgress::Done(voided)) => break voided,
            Err(refusal) => panic!("the bounded void never refuses: {refusal:?}"),
        }
        assert!(calls < 1000, "the sliced recovery always terminates");
    };
    assert!(done, "the resumed recovery voids");
    assert!(
        calls > 2,
        "75 opens take several 10-unit slices, got {calls}"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the resumed void takes the scoped branch"
    );
    assert!(
        harness.owner.adapter().open.is_empty(),
        "every wiped open leaves the map"
    );
    assert!(
        !harness.owner.adapter().has_seal_barrier(),
        "the resumed void sheds every barrier"
    );
    assert_eq!(
        harness.owner.ledger().census(),
        0,
        "every H8 role releases exactly once"
    );
    assert!(
        harness
            .owner
            .adapter()
            .scoped_recovery_progress_for_test()
            .is_none(),
        "no recovery stands after completion"
    );
    let mut budget = 1024usize;
    assert_eq!(
        harness.owner.void_ingest_break_bounded(&mut budget),
        Ok(RecoveryProgress::Done(false)),
        "the void applies exactly once"
    );
}

#[test]
fn seal_barrier_check_runs_bounded_and_resumes() {
    // Clearing 75 attested opens takes several 10-unit barrier
    // slices (no early exit without a barrier): tiny budgets
    // yield with the scan persisting, resuming clears. A barrier
    // still reports as soon as its first member is examined.
    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    harness.attest();
    for i in 0..75u64 {
        let begin = begin_bytes(1 + i, 1, create, 0);
        harness.ingest(&begin);
    }
    assert!(
        !harness.owner.adapter().has_seal_barrier(),
        "attested opens bar nothing (control)"
    );
    let mut budget = 10usize;
    assert_eq!(
        harness
            .owner
            .adapter_mut()
            .has_seal_barrier_bounded(&mut budget),
        BarrierCheck::Yielded,
        "10 units cannot clear 75 opens at once"
    );
    let mut calls = 1u64;
    let cleared = loop {
        let mut budget = 10usize;
        calls += 1;
        match harness
            .owner
            .adapter_mut()
            .has_seal_barrier_bounded(&mut budget)
        {
            BarrierCheck::Yielded => {}
            BarrierCheck::Clear => break true,
            BarrierCheck::Barrier => break false,
            BarrierCheck::BirthMismatch => {
                unreachable!("watchdog barrier scan never reports birth mismatch")
            }
        }
        assert!(calls < 1000, "the sliced scan always terminates");
    };
    assert!(cleared, "the resumed scan clears");
    assert!(calls > 2, "75 opens take several slices, got {calls}");
    // One unbound open barriers at once (early exit, still bounded).
    let barrier = begin_bytes_image(999, 1, create, 0, (COOKIE + 500, EXEC));
    harness.ingest(&barrier);
    let mut budget = 1024usize;
    assert_eq!(
        harness
            .owner
            .adapter_mut()
            .has_seal_barrier_bounded(&mut budget),
        BarrierCheck::Barrier,
        "the scan reports the barrier"
    );
}

#[test]
fn object_journal_ingest_break_void_drops_pre_break_begin() {
    // Keyrows C1 twin 3: an END ingested after the re-sync whose
    // BEGIN came before the void never converts: the void dropped
    // staged custody, so the terminal meets no open entry.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    assert!(!scene.adapter.open.is_empty(), "the BEGIN stages");
    let failure = scene
        .adapter
        .void_ingest_break_inner(&mut scene.model, JournalGap::IngestBreakLoss);
    assert_eq!(failure.gap, JournalGap::IngestBreakLoss);
    assert!(
        scene.adapter.open.is_empty(),
        "the void drops staged custody"
    );
    let producers = scene.producers();
    assert!(scene.adapter.bind_resource_producers(&producers));
    let cut = crate::events::EventDrain::over_domain(
        crate::events::ScriptedRecords::records(Vec::<Vec<u8>>::new(), 1),
        scene.retained_events.clone(),
    )
    .consumption_cut()
    .expect("an idle drain names its cut");
    scene
        .adapter
        .resolve_birth_cut(&cut, &producers)
        .expect("the linked lane re-syncs");
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin),
        "the pre-void BEGIN is gone: the END never converts"
    );
    assert!(scene.adapter.open.is_empty(), "no entry is recreated");
}

#[test]
fn object_journal_ingest_break_prepaid_storage_covers_fenced_void() {
    // Keyrows C1 twin 4: the void's prepaid bound covers the fenced
    // void's actual failure buffers (scope plus preserve/fence
    // effects) with a full second failure share to spare, and the
    // preserve step refuses the doomed live key before the fence
    // lands.
    use crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal registers");
    // A second call abandoned unboundedly on the live image: the
    // preserve step dooms the live key (a key accounts the image,
    // so the taint path does not apply).
    let outer = begin_bytes(1, 2, create, 0);
    scene.ingest(&outer);
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let bound = crate::semantics_objects::journal::joint_audit::raw_disposition_storage_bound(
        &scene.adapter,
        &scene.model,
    )
    .expect("finite void bound");
    let failure = scene
        .adapter
        .void_ingest_break_inner(&mut scene.model, JournalGap::IngestBreakLoss);
    assert_eq!(failure.gap, JournalGap::IngestBreakLoss);
    assert_eq!(
        failure.fence,
        Some(scene.adapter.consumed_through),
        "the void records its fence"
    );
    let state = scene.adapter.keys.get(&proof.key).expect("live key");
    assert!(
        state.refused,
        "the preserved abandonment refuses its live key"
    );
    let keys_total = scene.adapter.joint_void_diagnosis().keys_total as usize;
    assert_eq!(keys_total, 1);
    // Same accounting as the frame's `failure_storage`: capacity
    // bytes plus one allocation pad per non-empty buffer.
    let padded = |count: usize, unit: usize| {
        count.checked_mul(unit).expect("bounded test sizes")
            + if count == 0 {
                0
            } else {
                OWNED_ALLOCATION_PADDING
            }
    };
    let actual = padded(keys_total, std::mem::size_of::<ObjectDomain>())
        + padded(
            failure.effects.effects.capacity(),
            std::mem::size_of::<ObjectEffect>(),
        );
    assert!(
        bound
            >= std::mem::size_of::<crate::semantics_objects::journal::joint_driver::RawDisposition>(
            ) + std::mem::size_of::<
                crate::semantics_objects::journal::joint_audit::IngestedJointQuantum,
            >() + 2 * actual,
        "prepaid {bound} covers the fenced void's actual {actual} twice over"
    );
}

#[test]
fn object_journal_audit_void_records_fence_on_failure() {
    // Keyrows B1 twin: a seal voided through a failed audit records
    // the void's fence on its failure; a proof-only refusal below
    // the fence records none.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let malformed = JournalAuditReceipt::scripted(
        7,
        7,
        None,
        1,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    let failure = scene
        .seal_explicit(
            &malformed,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("malformed tick refuses");
    assert_eq!(failure.gap, JournalGap::Malformed);
    assert_eq!(
        failure.fence,
        Some(scene.adapter.consumed_through),
        "an audit void records its fence"
    );
    let fence = scene.adapter.consumed_through;
    let below = BootstrapReceipt::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence - 1,
        scene.closure_generation(),
    );
    let audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &audit,
            &below,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&below),
        )
        .expect_err("birth below the fence refuses");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
    assert_eq!(refused.fence, None, "a proof-only refusal records no fence");
}

#[test]
fn object_journal_unbounded_abandonment_releases_model_calls() {
    // I3 (fix6 controller ruling on the fix5 pins: ACCEPTED): a
    // neutral (effect-free S1) unbounded abandonment such as
    // ENTRY_COLLISION on C_Sign disposes per-call with the named
    // outcome_lost gap while the key keeps sealing (owner rules:
    // partial never stop, data always). The disposed call's
    // storage is released, the converted call stays held, and no
    // refusal sticks. Whole-key doom is now mutating-only (see
    // the converted-mutating twin below).
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function_n("C_Sign", 3);
    let sign = function_id("C_Sign");
    // One call converts (model holds its ticket); a second, never
    // converted, is then abandoned unboundedly.
    scene.ingest(&begin_bytes(1, 1, sign, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("open converts");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    scene.ingest(&begin_bytes(1, 2, sign, 0));
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let before = scene.model.project().gap(super::ObjectGap::OutcomeLost);
    let success = scene
        .seal(&bootstrap)
        .expect("neutral abandonment disposes per-call, key seals");
    assert!(
        success.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: super::ObjectGap::OutcomeLost
            }
        )),
        "the per-call disposal names its loss gap: {:?}",
        success.effects.effects
    );
    assert!(
        success.prefix.settled().is_empty(),
        "the disposed call settles nothing"
    );
    // The converted call stays held; the disposed call releases
    // its staging without touching the held ticket.
    assert_eq!(success.prefix.open_keys().len(), 1);
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    assert_eq!(
        scene.model.project().gap(super::ObjectGap::OutcomeLost) - before,
        1,
        "one disposed call names one loss gap"
    );
    assert!(
        !scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the key stays live after a neutral abandonment"
    );
    // The key keeps sealing: a later sign on the same key binds
    // (a vacuous reseal at an unchanged frontier waits per seal
    // semantics, so liveness is proved with new history).
    scene.ingest(&begin_bytes(1, 3, sign, 0));
    scene
        .seal(&bootstrap)
        .expect("later sign binds on the live key");
    assert_eq!(scene.model.project().usage.pending_calls, 2);
    assert!(
        !scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "no refusal sticks for a neutral abandonment"
    );
}

#[test]
fn object_journal_converted_neutral_abandonment_disposes_per_call() {
    // Carryover 9 + N2 (fix6 controller ruling on the fix5 pins:
    // ACCEPTED — renamed from
    // object_journal_converted_abandonment_refuses_and_disposes):
    // an unbounded abandonment staged on an already-CONVERTED
    // neutral call releases its model ticket per-call with the
    // named outcome_lost gap while the key keeps sealing (owner
    // rules: partial never stop, data always). Conversion never
    // outruns abandonment authority — the ticket releases — but
    // no refusal sticks for effect-free calls. Whole-key doom is
    // now mutating-only (see the converted-mutating twin below).
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function_n("C_Sign", 2);
    let sign = function_id("C_Sign");
    scene.ingest(&begin_bytes(1, 1, sign, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("open converts");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let before = scene.model.project().gap(super::ObjectGap::OutcomeLost);
    let success = scene
        .seal(&bootstrap)
        .expect("converted neutral abandonment disposes per-call");
    assert!(
        success.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: super::ObjectGap::OutcomeLost
            }
        )),
        "the converted disposal names its loss gap: {:?}",
        success.effects.effects
    );
    assert!(
        success.prefix.settled().is_empty(),
        "the disposed ticket settles nothing"
    );
    assert!(
        success.prefix.open_keys().is_empty(),
        "the disposed ticket stays released"
    );
    assert_eq!(scene.model.project().usage.pending_calls, 0);
    assert_eq!(
        scene.model.project().gap(super::ObjectGap::OutcomeLost) - before,
        1,
        "one disposed ticket names one loss gap"
    );
    assert!(
        !scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the key stays live after disposing its converted abandonment"
    );
    // The key keeps sealing: a later sign on the same key binds.
    scene.ingest(&begin_bytes(1, 2, sign, 0));
    scene
        .seal(&bootstrap)
        .expect("later sign binds on the live key");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    assert!(
        !scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the key stays live across the later seal"
    );
}

#[test]
fn object_journal_converted_mutating_abandonment_still_dooms() {
    // Fix6 twin of the converted-neutral disposal pin above (same
    // ENTRY_COLLISION reason, same converted shape): a mutating
    // call's abandonment still dooms the whole key (fail closed).
    // Per-call disposal is neutral-only per the fix6 controller
    // ruling.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, create, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("open converts");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("converted mutating abandonment still dooms");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    assert_eq!(scene.model.project().usage.pending_calls, 0);
    assert!(
        scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the mutating abandonment keeps its permanent refusal"
    );
}

#[test]
fn object_journal_converted_bounded_abandonment_waits_for_its_bound() {
    // Carryover 9 + N2: a converted call's bounded abandonment
    // without its corroborating return in the frontier waits
    // (BoundNotReady) instead of tainting as a model surprise;
    // the corroborated twin then seals with the bounded loss.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;

    for corroborated in [false, true] {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        let bootstrap = scene.bootstrap(proof, 0);
        scene.seal(&bootstrap).expect("open converts");
        let abandon = abandon_bytes(1, 1, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST, (COOKIE, EXEC));
        assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
        if corroborated {
            scene.ingest_ordinary(ordinary_for(&begin, 0));
            // The fence sits strictly above the corroborated bound,
            // so the frontier must cover it: one pad record.
            let mut pad = ordinary_for(&begin, 0);
            pad.slot = 99;
            scene.ingest_ordinary(pad);
        }
        if corroborated {
            let success = scene.seal(&bootstrap).expect("corroborated bound seals");
            assert!(success.prefix.settled().iter().any(|call| call.abandoned));
        } else {
            let failure = scene
                .seal(&bootstrap)
                .expect_err("uncorroborated converted bound waits");
            assert_eq!(failure.gap, JournalGap::BoundNotReady);
            assert!(
                !scene
                    .adapter
                    .keys
                    .get(&proof.key)
                    .expect("sealed key")
                    .tainted
            );
        }
    }
}

#[test]
fn seal_exit_abandoned_sign_disposes_per_call_and_later_sign_binds() {
    // Fix5: an exit-time unbounded abandonment of a neutral
    // (effect-free S1) call disposes per-call with a named loss
    // gap instead of dooming the whole key: the seal succeeds,
    // the key stays live, and later signs on the same key bind.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function_n("C_Sign", 3);
    let sign = function_id("C_Sign");
    scene.ingest(&begin_bytes(1, 1, sign, 0));
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    scene.ingest(&begin_bytes(1, 2, sign, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene
        .seal(&bootstrap)
        .expect("neutral abandonment disposes per-call, key seals");
    assert!(
        !scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the key keeps binding after a neutral abandonment"
    );
    assert!(
        success.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: super::ObjectGap::OutcomeLost
            }
        )),
        "the per-call disposal names its loss gap: {:?}",
        success.effects.effects
    );
    assert!(
        success
            .prefix
            .settled()
            .iter()
            .any(|call| call.function == sign),
        "the healthy sign converts in the same seal"
    );
    // A later sign on the same key binds too.
    scene.ingest(&begin_bytes(1, 3, sign, 0));
    scene
        .seal(&bootstrap)
        .expect("later sign binds on the live key");
    assert!(
        !scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the key stays live across the later seal"
    );
}

#[test]
fn seal_converted_sign_abandonment_disposes_and_key_continues() {
    // Fix5 converted twin: an unbounded abandonment staged on an
    // already-converted neutral call releases its model ticket
    // per-call (no whole-key doom) while the key keeps sealing.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function_n("C_Sign", 3);
    let sign = function_id("C_Sign");
    scene.ingest(&begin_bytes(1, 1, sign, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("open converts");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    scene.ingest(&begin_bytes(1, 2, sign, 0));
    let success = scene
        .seal(&bootstrap)
        .expect("converted neutral abandonment disposes per-call");
    assert_eq!(
        scene.model.project().usage.pending_calls,
        1,
        "one ticket released, one converted"
    );
    assert!(
        !scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the key stays live after disposing its converted abandonment"
    );
    assert!(
        success.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: super::ObjectGap::OutcomeLost
            }
        )),
        "the converted disposal names its loss gap: {:?}",
        success.effects.effects
    );
    scene.ingest(&begin_bytes(1, 3, sign, 0));
    scene
        .seal(&bootstrap)
        .expect("later sign binds on the live key");
}

#[test]
fn seal_exit_abandoned_create_still_dooms_key() {
    // Fix5 guard: an exit-time unbounded abandonment of a
    // mutating call still dooms the whole key (fail closed).
    // Per-call disposal is neutral-only.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, create, 0));
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("mutating abandonment still dooms");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    assert!(
        scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the mutating abandonment keeps its permanent refusal"
    );
}

#[test]
fn seal_time_doom_keeps_a_sibling_exact_history_on_a_wide_image() {
    // 33 live keys share one image. The doomed key's mutating
    // abandonment refuses it; a live sibling's own exact call (a
    // distinct invocation it alone claims) is the sibling's history:
    // the doom keeps it staged with its custody, however wide the
    // image's key list, and refuses only the doomed key.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let mut fixtures = Vec::new();
    let mut siblings = Vec::new();
    for _ in 0..32 {
        let mut fixture = AttestationFixture::new(image_default());
        let admitted = fixture.admit_session_function(SESSION, "C_CreateObject");
        siblings.push(scene.adapter.attest_key(&admitted).expect("key attests"));
        fixtures.push(fixture);
    }
    let sibling = siblings[0].key;
    assert_ne!(sibling, proof.key, "precondition: a distinct sibling key");
    assert_eq!(
        scene.adapter.image_keys[&(COOKIE, EXEC)].len(),
        33,
        "precondition: one wide image"
    );
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, create, 0));
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    assert_eq!(
        scene.ingest(&begin_bytes(2, 1, create, 0)),
        JournalDisposition::BeginAdmitted
    );
    let sibling_native = {
        let (native, entry) = scene
            .adapter
            .open
            .iter()
            .find(|(_, entry)| entry.abandon.is_none())
            .expect("the sibling's staged call");
        let staged = entry.begin;
        let claim = keepup_claim_for_begin(&staged, staged.session_word());
        let native = *native;
        scene
            .adapter
            .claims
            .edit()
            .entry(identity_of_begin(&staged))
            .or_default()
            .entry(sibling)
            .or_default()
            .push_back(claim);
        scene.adapter.claim_counts += 1;
        native
    };
    let doomed_ordinal = scene
        .adapter
        .open
        .values()
        .find(|entry| entry.abandon.is_some())
        .expect("the doomed original")
        .begin_ordinal;
    let sibling_ordinal = scene.adapter.open[&sibling_native].begin_ordinal;
    assert!(
        scene
            .adapter
            .ledger
            .h8_open_bytes_for_test(sibling_ordinal)
            .is_some(),
        "precondition: the sibling's original holds H8 custody"
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("the mutating abandonment dooms its key");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    let mut polls = 0usize;
    loop {
        let mut budget = SCOPED_RECOVERY_SLICE;
        if scene
            .adapter
            .drive_rejections(&mut scene.model, &mut budget)
        {
            break;
        }
        polls += 1;
        assert!(polls < 1_000, "the doom completes");
    }
    assert!(
        scene.adapter.keys[&proof.key].refused,
        "the doomed key is refused"
    );
    assert!(
        !scene.adapter.keys[&sibling].refused,
        "the sibling keeps sealing"
    );
    assert!(
        scene.adapter.open.contains_key(&sibling_native),
        "the sibling's exact original stays staged"
    );
    assert_eq!(
        scene.adapter.open.len(),
        1,
        "only the doomed key's own original drops"
    );
    assert!(
        scene
            .adapter
            .ledger
            .h8_open_bytes_for_test(sibling_ordinal)
            .is_some(),
        "the sibling keeps its H8 custody"
    );
    assert!(
        scene
            .adapter
            .ledger
            .h8_open_bytes_for_test(doomed_ordinal)
            .is_none(),
        "the doomed original refunds its custody"
    );
}

#[test]
fn seal_time_doom_keeps_a_sibling_exact_refused_begin_on_a_wide_image() {
    // The refused-begin twin: the sibling's exact call was refused for
    // capacity. The doom keeps it (and its census) and drops only the
    // doomed key's own history, however wide the image's key list.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 1,
            ..JournalLimits::policy()
        },
    );
    let proof = scene.attest();
    let mut fixtures = Vec::new();
    let mut sibling = None;
    for _ in 0..32 {
        let mut fixture = AttestationFixture::new(image_default());
        let admitted = fixture.admit_session_function(SESSION, "C_CreateObject");
        let key = scene
            .adapter
            .attest_key(&admitted)
            .expect("key attests")
            .key;
        sibling.get_or_insert(key);
        fixtures.push(fixture);
    }
    let sibling = sibling.expect("a sibling key");
    assert_eq!(scene.adapter.image_keys[&(COOKIE, EXEC)].len(), 33);
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, create, 0));
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    assert_eq!(
        scene.ingest(&begin_bytes(2, 1, create, 0)),
        JournalDisposition::BeginRefusedCapacity
    );
    {
        let refused = *scene
            .adapter
            .refused
            .first()
            .expect("the sibling's refused call");
        let claim = AdmittedJournalClaim {
            admission: 0,
            return_ns: 0,
            returned: CallFingerprint {
                image: refused.image,
                function: refused.function,
                pid_tgid: refused.pid_tgid,
                entry_ns: refused.entry_ns,
                slot: refused.slot,
                session: refused.session,
                mechanism: refused.mechanism,
                capture: refused.capture,
                slot_id: refused.slot_id,
                flags: refused.flags,
                user_type: refused.user_type,
            },
            rv: 0,
        };
        scene
            .adapter
            .claims
            .edit()
            .entry(refused.identity())
            .or_default()
            .entry(sibling)
            .or_default()
            .push_back(claim);
        scene.adapter.claim_counts += 1;
    }
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("the mutating abandonment dooms its key");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    let mut polls = 0usize;
    loop {
        let mut budget = SCOPED_RECOVERY_SLICE;
        if scene
            .adapter
            .drive_rejections(&mut scene.model, &mut budget)
        {
            break;
        }
        polls += 1;
        assert!(polls < 1_000, "the doom completes");
    }
    assert!(
        scene.adapter.keys[&proof.key].refused,
        "the doomed key is refused"
    );
    assert!(
        !scene.adapter.keys[&sibling].refused,
        "the sibling keeps sealing"
    );
    assert_eq!(
        scene.adapter.refused.len(),
        1,
        "the sibling's exact refused begin stays staged"
    );
    assert!(scene.adapter.open.is_empty(), "the doomed original drops");
}

#[test]
fn seal_mixed_neutral_and_mutating_abandonment_still_dooms() {
    // Fix5 guard: one mutating abandonment dominates any number
    // of neutral ones — the partition dooms the key (fail
    // closed) instead of disposing around the mutating call.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof_sign = scene.attest_function("C_Sign");
    let proof_create = scene.attest();
    assert_eq!(
        proof_sign.key, proof_create.key,
        "precondition: one key holds both calls"
    );
    let sign = function_id("C_Sign");
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, sign, 0));
    scene.ingest(&abandon_bytes(
        1,
        1,
        JOURNAL_REASON_EXEC_EXIT,
        (COOKIE, EXEC),
    ));
    scene.ingest(&begin_bytes(1, 2, create, 0));
    scene.ingest(&abandon_bytes(
        1,
        2,
        JOURNAL_REASON_EXEC_EXIT,
        (COOKIE, EXEC),
    ));
    let bootstrap = scene.bootstrap(proof_sign, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("the mutating abandonment still dooms");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    assert!(
        scene
            .adapter
            .keys
            .get(&proof_sign.key)
            .expect("sealed key")
            .refused,
        "the mixed abandonment keeps its permanent refusal"
    );
}

#[test]
fn void_with_staged_sign_abandonment_preserves_key_and_rebirths() {
    // Fix5 preserve twin: a void wiping a staged neutral
    // abandonment preserves no doom and taints no image — the
    // fence suffices for effect-free calls, so the key rebirths
    // above the fence and later signs bind.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_Sign");
    let sign = function_id("C_Sign");
    let outer = begin_bytes(1, 1, sign, 0);
    scene.ingest(&outer);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    let failure = scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    assert!(
        !scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("voided key")
            .refused,
        "the void preserves no doom for a neutral abandonment"
    );
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "the void taints no image for a neutral abandonment"
    );
    // The key rebirths above the fence and a later sign binds.
    let fence = scene.adapter.consumed_through;
    let reproof = scene.attest_function("C_Sign");
    assert_eq!(reproof, proof);
    scene.ingest(&begin_bytes(1, 2, sign, 0));
    let grant = SessionBirthGrant::scripted(
        reproof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    scene
        .seal_at(&rebirth, 8)
        .expect("post-void rebirth binds the later sign");
    assert!(
        !scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("rebound key")
            .refused,
        "the rebirth keeps the key live"
    );
}

#[test]
fn object_journal_void_fenced_sibling_binds_and_tracks() {
    // Joint re-entry (sibling incarnation): a fault void fences a
    // live registered key without dooming it. A fresh instance for
    // the same image (a re-offered birth after a take failure, or a
    // stall re-observation) names a new key. The old sibling's
    // converted history sits entirely below the void fence, so the
    // new sibling binds past it, births at the fence, and tracks
    // new sessions; the old key's below-fence receipt keeps
    // refusing.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    let failure = scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    assert!(
        !scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("voided key")
            .refused,
        "a neutral void dooms nothing"
    );
    let fence = scene.adapter.consumed_through;
    let second = begin_bytes(1, 2, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    // The sibling's admission pairs the staged entry's physical
    // words (production admissions carry the observed invocation's
    // own words; the scene pairs them like `prepare_claims` does
    // for the first fixture).
    let mut other = AttestationFixture::new(image_default());
    let staged = scene
        .adapter
        .open
        .values()
        .find(|entry| entry.begin_ordinal > fence)
        .expect("post-void staged entry");
    let staged_cut = staged.begin_ordinal;
    let staged_event = staged.end.expect("staged END").end.payload_base().event;
    let admitted = other.admit_original_event("C_CreateObject", staged_event);
    let sibling = scene
        .adapter
        .attest_key(&admitted)
        .expect("a sibling binds past a void-fenced sibling");
    assert_ne!(sibling.key, proof.key, "the fresh instance names a new key");
    scene
        .paired_admissions
        .insert(staged_cut, admitted.h0_ordinal());
    let grant = SessionBirthGrant::scripted(
        sibling,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let success = scene
        .seal_at(&rebirth, 8)
        .expect("the sibling tracks new sessions past the void");
    assert_eq!(
        success.prefix.settled().len(),
        1,
        "the post-void creation settles on the sibling"
    );
    assert_eq!(
        success.prefix.domain(),
        sibling.domain(),
        "the sibling seals its own domain"
    );
    let stale = scene
        .seal_at(&bootstrap, 8)
        .expect_err("the below-fence receipt keeps refusing");
    assert_eq!(stale.gap, JournalGap::BootstrapMismatch);
}

#[test]
fn object_journal_fenced_taint_evidence_lifts_for_fresh_birth() {
    // Joint re-entry (taint quarantine): history re-presented
    // after a void contradicts the voided window (the floors still
    // hold the wiped sequences), which taints the image through
    // the production contradiction path. The taint evidence sits
    // inside the fenced window, so a fresh birth at the fence
    // lifts the quarantine and tracks; a taint rooted past the
    // fence still refuses.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let staged = begin_bytes(1, 2, create, 0);
    scene.ingest(&staged);
    scene.ingest(&end_bytes(&staged, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    let fence = scene.adapter.consumed_through;
    assert_eq!(
        scene.ingest(&staged),
        JournalDisposition::Contradiction(JournalContradiction::SequenceRegression),
        "re-presented voided history contradicts the retained floors"
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "the contradiction taints the image"
    );
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fenced taint lifts");
    scene.attest();
    let fresh = begin_bytes(1, 3, create, 0);
    scene.ingest(&fresh);
    scene.ingest(&end_bytes(&fresh, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    scene
        .seal_at(&rebirth, 8)
        .expect("fresh history seals past the lifted taint");
    // A taint rooted past the fence never lifts: the same scene
    // duplicates a fresh invocation and the next birth refuses.
    let genuine = begin_bytes(1, 9, create, 0);
    scene.ingest(&genuine);
    assert_eq!(
        scene.ingest(&genuine),
        JournalDisposition::Contradiction(JournalContradiction::DuplicateBegin),
        "a fresh duplicate is genuine evidence"
    );
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        scene.adapter.consumed_through,
        scene.closure_generation(),
    );
    assert_eq!(
        BootstrapReceipt::attest(&scene.adapter, &grant),
        Err(BirthRefusal::ImageTainted),
        "fresh taint evidence keeps refusing"
    );
}

#[test]
fn object_journal_void_fenced_dead_binding_mints_fresh_incarnation() {
    // Joint re-entry (incarnation): a void dooms the tracked key
    // (a staged abandonment with corroborated negative evidence).
    // The doom stands: the old proof keeps refusing and its model
    // domain stays retired. The same binding (the continuing
    // process) mints a fresh incarnation key instead, which births
    // at the fence and tracks new sessions in its own domain.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    use pkcs11_types::CkRv;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(1, 2, getattr, 0);
    scene.ingest(&outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    let failure = scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    assert!(
        scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("voided key")
            .refused,
        "the void dooms the key on negative evidence"
    );
    let fence = scene.adapter.consumed_through;
    let reborn = scene.attest_function("C_CreateObject");
    assert_ne!(
        reborn.key, proof.key,
        "re-entry mints a fresh incarnation, never the doomed key"
    );
    assert_ne!(
        reborn.domain(),
        proof.domain(),
        "the incarnation tracks its own model domain"
    );
    let grant = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let second = begin_bytes(1, 3, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    let success = scene
        .seal_at(&rebirth, 8)
        .expect("the incarnation tracks new sessions past the void");
    assert_eq!(success.prefix.settled().len(), 1);
    assert_eq!(success.prefix.domain(), reborn.domain());
    let stale = scene
        .seal_at(&bootstrap, 8)
        .expect_err("the doomed proof keeps refusing");
    assert_eq!(stale.gap, JournalGap::DomainTainted);
}

/// A sole key that sealed once, then a seal-time doom grounded in a
/// dead frame with no void anywhere: the live shape where a
/// proof-destroying fallback close found no fence to mint past.
/// Returns the doomed proof and its bootstrap.
fn fallback_fence_doomed_scene() -> (Scene, JournalDomainProof, BootstrapReceipt) {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    use pkcs11_types::CkRv;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    scene.attest_session_function(SESSION, "C_GetAttributeValue");
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(1, 2, getattr, 0);
    scene.ingest(&outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let doom = scene.seal(&bootstrap).expect_err("seal-time doom");
    assert_eq!(doom.gap, JournalGap::DomainTainted);
    assert!(scene.adapter.keys[&proof.key].refused);
    assert_eq!(*scene.adapter.voided_through, 0, "no void in this run");
    (scene, proof, bootstrap)
}

#[test]
fn object_journal_fallback_close_mints_fenced_successor() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let (mut scene, proof, bootstrap) = fallback_fence_doomed_scene();
    // Control: without the close's fence the dead binding stays
    // doomed (the live refusal storm: no void ever fences it).
    let stuck = scene.attest_function("C_CreateObject");
    assert_eq!(stuck.key, proof.key, "an unfenced death mints nothing");
    let fence = scene.adapter.consumed_through;
    let decision = scene
        .adapter
        .fence_destroyed_proof(&proof, fence)
        .expect("the close fences the doomed key");
    assert_eq!(
        decision,
        FallbackFenceDecision {
            fence,
            chain: 0,
            backoff_passes: 0,
            successor_allowed: true,
            straddlers: 0,
            straddlers_at_least: false,
        }
    );
    assert_eq!(
        decision.gap_reason(3),
        format!(
            "install_segment_fallback_fenced calls=3 fence={fence} chain=0 backoff_passes=0 successor=minted straddlers=0"
        )
    );
    assert_eq!(
        scene.adapter.fence_destroyed_proof(&proof, fence + 5),
        None,
        "one decision per closed key"
    );
    let reborn = scene.attest_function("C_CreateObject");
    assert_eq!(
        reborn.key,
        JournalDomainKey {
            incarnation: proof.key.incarnation + 1,
            ..proof.key
        },
        "the close mints the next incarnation"
    );
    assert_ne!(reborn.domain(), proof.domain(), "fresh model domain");
    let below = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        fence - 1,
        scene.closure_generation(),
    );
    assert_eq!(
        BootstrapReceipt::attest(&scene.adapter, &below),
        Err(BirthRefusal::BelowVoidFence),
        "no successor birth certifies history below the close"
    );
    let grant = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("at-fence birth");
    let create = function_id("C_CreateObject");
    let second = begin_bytes(1, 3, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    let success = scene
        .seal(&rebirth)
        .expect("the successor seals fresh post-fence proof");
    assert_eq!(success.prefix.settled().len(), 1);
    assert_eq!(success.prefix.domain(), reborn.domain());
    let stale = scene.seal(&bootstrap).expect_err("old proof refuses");
    assert_eq!(stale.gap, JournalGap::DomainTainted);
}

/// How the call that refuses the successor's birth sits against
/// the predecessor's fallback fence (each variant names its place
/// relative to that fence).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StraddleShape {
    /// BEGIN is the last ordinal at the fence, END after it.
    BeginAt,
    /// BEGIN strictly below the fence (later rows follow it), END
    /// after the fence.
    BeginBelow,
    /// BEGIN and END both at or below the fence: not a straddler.
    EndedBefore,
    /// BEGIN and an ABANDON both at or below the fence: the call
    /// ended there without a return, so it is not a straddler.
    AbandonedBefore,
    /// BEGIN and a corroborated ordinary return both at or below
    /// the fence (no END): proven returned, not a straddler.
    ReturnedBefore,
    /// BEGIN at the fence, its corroborated ordinary return after
    /// it (no END): a straddler.
    ReturnedAfter,
    /// BEGIN above the fence, at or below the successor's birth
    /// cut: a plain birth mismatch, not a straddler.
    BeginAbove,
    /// Two calls BEGIN at or below the fence and END after it: the
    /// seal pays for and counts the first, and stops with the
    /// second unvisited, so the count is a lower bound.
    TwoStraddlers,
    /// A straddler in the open table, then a second call refused
    /// for open capacity (a retained refused BEGIN) before the
    /// fence: the open scan decides on the straddler with the
    /// refused row unvisited, so the count is a lower bound.
    OpenThenRefused,
    /// Both calls refused for open capacity before the fence: the
    /// refused scan decides on the first with the second
    /// unvisited (no open straddler counted, a lower bound).
    TwoRefused,
    /// One capacity-refused BEGIN before the fence, its
    /// corroborated return after it: an exact straddler.
    RefusedReturnedAfter,
    /// One capacity-refused BEGIN and its corroborated return both
    /// before the fence: exactly no straddler.
    RefusedReturnedBefore,
    /// One capacity-refused BEGIN before the fence with no return
    /// seen: unknown, so zero is only a lower bound.
    RefusedUnreturned,
    /// A refused BEGIN returned after the fence (an exact
    /// straddler), then a second refused BEGIN left unvisited:
    /// the refused phase's own tail makes the count a lower bound.
    RefusedReturnedThenRefused,
    /// A capacity-refused BEGIN strictly above the fence (at the
    /// successor's birth cut), its return after the cut: a plain
    /// mismatch, never a straddler of that fence.
    RefusedAbove,
}

/// Run one straddle shape: returns the seal's gap, the successor's
/// recorded straddler mark, its sealed frontier and the successor
/// close's decision.
fn fallback_fence_straddle(
    shape: StraddleShape,
    reseed_before_close: bool,
) -> (
    Option<JournalGap>,
    Option<u64>,
    u64,
    FallbackFenceDecision,
    u64,
) {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // A failed create: its ordinary return corroborates the call
    // without any object effect (an affecting return on the dead
    // key's image would taint it instead).
    const FAILED: u64 = pkcs11_types::CkRv::ARGUMENTS_BAD.0;
    let (mut scene, proof, _) = fallback_fence_doomed_scene();
    let create = function_id("C_CreateObject");
    let call = begin_bytes(1, 3, create, 0);
    let begin_at = scene.adapter.consumed_through + 1;
    let refused_single = matches!(
        shape,
        StraddleShape::RefusedReturnedAfter
            | StraddleShape::RefusedReturnedBefore
            | StraddleShape::RefusedUnreturned
            | StraddleShape::RefusedReturnedThenRefused
    );
    if shape == StraddleShape::TwoRefused || refused_single {
        scene.adapter.limits.open_calls = scene.adapter.open.len();
    }
    if !matches!(
        shape,
        StraddleShape::BeginAbove | StraddleShape::RefusedAbove
    ) {
        scene.ingest(&call);
        assert_eq!(scene.adapter.consumed_through, begin_at);
    }
    if shape == StraddleShape::OpenThenRefused {
        scene.adapter.limits.open_calls = scene.adapter.open.len();
    }
    let second = begin_bytes(1, 4, create, 0);
    if matches!(
        shape,
        StraddleShape::TwoStraddlers | StraddleShape::OpenThenRefused | StraddleShape::TwoRefused
    ) {
        scene.ingest(&second);
    }
    if matches!(
        shape,
        StraddleShape::OpenThenRefused | StraddleShape::TwoRefused
    ) {
        let refused = usize::from(shape == StraddleShape::TwoRefused) + 1;
        assert_eq!(
            scene.adapter.refused.len(),
            refused,
            "{shape:?}: control: the capacity refusals are retained"
        );
    }
    if shape == StraddleShape::EndedBefore {
        scene.ingest(&end_bytes(&call, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    }
    if shape == StraddleShape::RefusedReturnedThenRefused {
        scene.ingest(&second);
    }
    if refused_single {
        let refused = 1 + usize::from(shape == StraddleShape::RefusedReturnedThenRefused);
        assert_eq!(
            scene.adapter.refused.len(),
            refused,
            "{shape:?}: control: refused"
        );
    }
    if shape == StraddleShape::RefusedReturnedBefore {
        scene.ingest_ordinary(ordinary_for(&call, FAILED));
        assert!(
            scene.adapter.refused[0].corroborated_return.is_some(),
            "control: the refused row's return is corroborated"
        );
    }
    if shape == StraddleShape::ReturnedBefore {
        assert_eq!(
            scene.ingest_ordinary(ordinary_for(&call, FAILED)),
            JournalDisposition::ReturnObserved
        );
    }
    if shape == StraddleShape::AbandonedBefore {
        use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
        scene.ingest(&abandon_bytes(
            1,
            3,
            JOURNAL_REASON_EXEC_EXIT,
            (COOKIE, EXEC),
        ));
    }
    if shape == StraddleShape::BeginBelow {
        // Unrelated rows land after the BEGIN, before the close.
        let other = begin_bytes(2, 9, function_id("C_GetAttributeValue"), 0);
        scene.ingest(&other);
        assert!(scene.adapter.consumed_through > begin_at);
    }
    let fence = scene.adapter.consumed_through;
    scene
        .adapter
        .fence_destroyed_proof(&proof, fence)
        .expect("the close fences the doomed key");
    let reborn = scene.attest_function("C_CreateObject");
    assert_eq!(reborn.key.incarnation, proof.key.incarnation + 1);
    let mut birth_cut = fence;
    if matches!(
        shape,
        StraddleShape::RefusedReturnedAfter | StraddleShape::RefusedReturnedThenRefused
    ) {
        scene.ingest_ordinary(ordinary_for(&call, FAILED));
        assert!(
            scene.adapter.refused[0]
                .corroborated_return
                .is_some_and(|at| at > fence),
            "control: the refused row's return lands after the fence"
        );
    }
    if shape == StraddleShape::ReturnedAfter {
        assert_eq!(
            scene.ingest_ordinary(ordinary_for(&call, FAILED)),
            JournalDisposition::ReturnObserved
        );
        assert!(scene.adapter.consumed_through > fence);
    }
    if shape == StraddleShape::BeginAbove {
        scene.ingest(&call);
        birth_cut = scene.adapter.consumed_through;
    }
    if shape == StraddleShape::RefusedAbove {
        scene.adapter.limits.open_calls = scene.adapter.open.len();
        assert_eq!(
            scene.ingest(&call),
            JournalDisposition::BeginRefusedCapacity,
            "control: the above-fence call is a capacity refusal"
        );
        birth_cut = scene.adapter.consumed_through;
        assert!(
            birth_cut > fence,
            "control: the refused BEGIN is above the fence"
        );
        scene.ingest_ordinary(ordinary_for(&call, FAILED));
        assert!(
            scene.adapter.refused[0]
                .corroborated_return
                .is_some_and(|at| at > birth_cut),
            "control: its return lands past the cut"
        );
    }
    // The returned shapes carry no END: the corroborated ordinary
    // return is their only terminal evidence.
    if !matches!(
        shape,
        StraddleShape::EndedBefore
            | StraddleShape::AbandonedBefore
            | StraddleShape::ReturnedBefore
            | StraddleShape::ReturnedAfter
            | StraddleShape::TwoRefused
            | StraddleShape::RefusedReturnedAfter
            | StraddleShape::RefusedReturnedBefore
            | StraddleShape::RefusedUnreturned
            | StraddleShape::RefusedReturnedThenRefused
            | StraddleShape::RefusedAbove
    ) {
        scene.ingest(&end_bytes(&call, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    }
    // A capacity-refused BEGIN keeps no open row, so it stays
    // retained without an END here (still in flight at the seal).
    if shape == StraddleShape::TwoStraddlers {
        scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 71));
    }
    let grant = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        birth_cut,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant)
        .unwrap_or_else(|refusal| panic!("{shape:?}: at-fence birth {refusal:?}"));
    let gap = scene.seal(&rebirth).err().map(|failure| failure.gap);
    let straddler = scene
        .adapter
        .death_marks
        .get(&reborn.key)
        .and_then(|marks| marks.straddler);
    let sealed = scene.adapter.keys[&reborn.key].sealed_through;
    if reseed_before_close {
        // A new episode: the reseed of the refused birth's image.
        scene.adapter.clear_bootstraps_for_reseed(COOKIE, EXEC);
    }
    let close_at = scene.adapter.consumed_through;
    let decision = scene
        .adapter
        .fence_destroyed_proof(&reborn, close_at)
        .expect("the successor's own close fences it");
    (gap, straddler, sealed, decision, begin_at)
}

/// The refused-phase twin of the unfenced cell: two capacity-refused
/// BEGINs on an incarnation-0 key (no inherited fence) and an
/// attach-observed birth. The refused scan decides on the first with
/// the second unread, yet with no fence there is no straddler and no
/// lower bound.
#[test]
fn object_journal_unfenced_refused_tail_flags_no_bound() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_CreateObject");
    assert_eq!(proof.key.incarnation, 0, "control: no predecessor");
    let create = function_id("C_CreateObject");
    scene.adapter.limits.open_calls = scene.adapter.open.len();
    for sequence in [3, 4] {
        assert_eq!(
            scene.ingest(&begin_bytes(1, sequence, create, 0)),
            JournalDisposition::BeginRefusedCapacity
        );
    }
    assert_eq!(scene.adapter.refused.len(), 2, "control: two refused rows");
    let birth = BootstrapReceipt::scripted(
        proof,
        BirthKind::AttachObserved,
        scene.adapter.consumed_through,
        scene.closure_generation(),
    );
    let visits_before = scene.adapter.barrier_row_visits_for_test();
    let gap = scene.seal(&birth).err().map(|failure| failure.gap);
    let visits = scene.adapter.barrier_row_visits_for_test() - visits_before;
    let marks = scene
        .adapter
        .death_marks
        .get(&proof.key)
        .map(|marks| (marks.straddler, marks.straddlers_unscanned));
    // No entry at all: the mismatch arm records death marks only
    // for a straddler or an unscanned remainder, so absence is the
    // no-bound verdict. The visit count below proves the scan ran.
    assert!(
        marks.is_none(),
        "an unfenced refused tail records no death-marks entry: neither a straddler nor a bound"
    );
    assert_eq!(
        visits, 1,
        "the paid scan visits exactly the deciding row; the second refusal stays unread"
    );
    assert_eq!(
        (gap, marks.unwrap_or((None, false))),
        (Some(JournalGap::BootstrapMismatch), (None, false)),
        "an unfenced refused tail records neither a straddler nor a bound"
    );
}

/// A plain birth mismatch on a key with no inherited fallback
/// fence (incarnation 0) is never a straddler, so rows left
/// unvisited past it raise no lower-bound flag: only a fence the
/// key inherited can make an unvisited row a possible straddler.
#[test]
fn object_journal_unfenced_mismatch_flags_no_straddler_bound() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_CreateObject");
    assert_eq!(proof.key.incarnation, 0, "control: no predecessor");
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 3, create, 0);
    let second = begin_bytes(1, 4, create, 0);
    scene.ingest(&first);
    scene.ingest(&second);
    let birth_cut = scene.adapter.consumed_through;
    // An unrelated later row on another thread: whichever row
    // decides, an open row stays unvisited past it.
    scene.ingest(&begin_bytes(2, 9, function_id("C_GetAttributeValue"), 0));
    // Every call stays open at the seal.
    assert_eq!(scene.adapter.open.len(), 3, "control: three open rows");
    // An attach-observed birth decides through the seal scan (an
    // exec-marker birth refuses before it).
    let birth = BootstrapReceipt::scripted(
        proof,
        BirthKind::AttachObserved,
        birth_cut,
        scene.closure_generation(),
    );
    let gap = scene.seal(&birth).err().map(|failure| failure.gap);
    let marks = scene
        .adapter
        .death_marks
        .get(&proof.key)
        .map(|marks| (marks.straddler, marks.straddlers_unscanned));
    assert_eq!(
        (gap, marks.unwrap_or((None, false))),
        (Some(JournalGap::BootstrapMismatch), (None, false)),
        "an unfenced mismatch records neither a straddler nor a bound"
    );
}

/// A call that begins at or below the fallback fence and returns
/// after it refuses the successor's birth (`BootstrapMismatch`),
/// converts nothing, and is counted as a straddler in the
/// successor's own close decision, apart from its replayed calls.
/// A call ended before the fence, or begun above it, is a plain
/// mismatch with no straddler count.
#[test]
fn object_journal_fallback_fence_straddler_is_never_attributed() {
    let rows = [
        StraddleShape::BeginAt,
        StraddleShape::BeginBelow,
        StraddleShape::EndedBefore,
        StraddleShape::AbandonedBefore,
        StraddleShape::ReturnedBefore,
        StraddleShape::ReturnedAfter,
        StraddleShape::BeginAbove,
        StraddleShape::TwoStraddlers,
    ]
    .map(|shape| {
        let (gap, straddler, sealed, decision, begin_at) = fallback_fence_straddle(shape, false);
        (
            shape,
            gap,
            straddler.map(|begin| begin == begin_at),
            sealed,
            (decision.straddlers, decision.straddlers_at_least),
            decision.chain,
            decision.gap_reason(1).ends_with(&format!(
                " straddlers{}{}",
                if decision.straddlers_at_least {
                    ">="
                } else {
                    "="
                },
                decision.straddlers
            )),
        )
    });
    use StraddleShape::*;
    let mismatch = Some(JournalGap::BootstrapMismatch);
    assert_eq!(
        rows,
        [
            (BeginAt, mismatch, Some(true), 0, (1, false), 1, true),
            (BeginBelow, mismatch, Some(true), 0, (1, true), 1, true),
            (EndedBefore, mismatch, None, 0, (0, false), 1, true),
            (AbandonedBefore, mismatch, None, 0, (0, false), 1, true),
            (ReturnedBefore, mismatch, None, 0, (0, false), 1, true),
            (ReturnedAfter, mismatch, Some(true), 0, (1, false), 1, true),
            (BeginAbove, mismatch, None, 0, (0, false), 1, true),
            (TwoStraddlers, mismatch, Some(true), 0, (1, true), 1, true),
        ],
        "straddlers refuse, convert nothing and are counted only when they cross the fence"
    );
}

/// Rows the refusing scan left unvisited may be capacity-refused
/// BEGINs as well as open rows: either kind makes the count a lower
/// bound, in the open phase (a refused row after the deciding
/// straddler) and in the refused phase (a refused row after the
/// deciding refused one).
#[test]
fn object_journal_refused_rows_past_the_decision_bound_the_count() {
    let rows = [
        StraddleShape::OpenThenRefused,
        StraddleShape::TwoRefused,
        StraddleShape::RefusedReturnedAfter,
        StraddleShape::RefusedReturnedBefore,
        StraddleShape::RefusedUnreturned,
        StraddleShape::RefusedReturnedThenRefused,
        StraddleShape::RefusedAbove,
    ]
    .map(|shape| {
        let (gap, straddler, _, decision, begin_at) = fallback_fence_straddle(shape, false);
        (
            shape,
            gap,
            straddler.map(|begin| begin == begin_at),
            (decision.straddlers, decision.straddlers_at_least),
        )
    });
    use StraddleShape::*;
    let mismatch = Some(JournalGap::BootstrapMismatch);
    assert_eq!(
        rows,
        [
            (OpenThenRefused, mismatch, Some(true), (1, true)),
            (TwoRefused, mismatch, None, (0, true)),
            (RefusedReturnedAfter, mismatch, Some(true), (1, false)),
            (RefusedReturnedBefore, mismatch, None, (0, false)),
            (RefusedUnreturned, mismatch, None, (0, true)),
            (RefusedReturnedThenRefused, mismatch, Some(true), (1, true)),
            (RefusedAbove, mismatch, None, (0, false)),
        ],
        "an unvisited refused row past the decision is a possible straddler"
    );
}

/// B4 (round 13): a straddler tallied by a refused birth belongs to
/// that episode. A reseed of the image starts a new one, so the
/// key's later close reports no straddler; the same close without
/// the reseed still reports it (control).
#[test]
fn object_journal_reseed_clears_the_straddler_tally() {
    let rows = [false, true].map(|reseed| {
        let (gap, straddler, _, decision, begin_at) =
            fallback_fence_straddle(StraddleShape::TwoStraddlers, reseed);
        (
            reseed,
            gap,
            straddler == Some(begin_at),
            decision.straddlers,
            decision.straddlers_at_least,
        )
    });
    let mismatch = Some(JournalGap::BootstrapMismatch);
    assert_eq!(
        rows,
        [
            (false, mismatch, true, 1, true),
            (true, mismatch, true, 0, false),
        ],
        "only the episode that refused reports its straddlers"
    );
}

/// Doom a minted successor on its first seal (no validated birth):
/// birth at `fence`, then an exit-grounded abandonment with
/// corroborated negative evidence refuses the key.
fn doom_unsealed_successor(
    scene: &mut Scene,
    successor: JournalDomainProof,
    fence: u64,
    thread: u64,
) {
    let grant = SessionBirthGrant::scripted(
        successor,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let receipt = BootstrapReceipt::attest(&scene.adapter, &grant).expect("successor birth");
    doom_sealed_key(scene, &receipt, thread);
    assert_eq!(
        scene.adapter.keys[&successor.key].sealed_through, 0,
        "the successor never validated a birth"
    );
}

/// Doom one key at its next seal: an exit-grounded abandonment
/// with corroborated negative evidence (dead-frame grounding).
fn doom_sealed_key(scene: &mut Scene, receipt: &BootstrapReceipt, thread: u64) {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
    use pkcs11_types::CkRv;

    scene.attest_session_function(SESSION, "C_GetAttributeValue");
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(thread, 1, getattr, 0);
    scene.ingest(&outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(thread, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let doom = scene.seal(receipt).expect_err("seal-time doom");
    assert_eq!(doom.gap, JournalGap::DomainTainted);
    assert!(scene.adapter.keys[&receipt.proof().key].refused);
}

#[test]
fn object_journal_fallback_successor_without_progress_backs_off_then_recovers() {
    use crate::semantics_key_use::RESEED_COOLDOWN_PASSES;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let (mut scene, proof, _) = fallback_fence_doomed_scene();
    let fence = scene.adapter.consumed_through;
    scene
        .adapter
        .fence_destroyed_proof(&proof, fence)
        .expect("first close");
    let first = scene.attest_function("C_CreateObject");
    assert_eq!(first.key.incarnation, proof.key.incarnation + 1);
    // The successor dies at once without a validated birth: its
    // first seal dooms it (dead-frame grounding), then its own
    // proof-destroying close fences it.
    doom_unsealed_successor(&mut scene, first, fence, 20);
    let fence2 = scene.adapter.consumed_through;
    let decision = scene
        .adapter
        .fence_destroyed_proof(&first, fence2)
        .expect("the successor's close");
    assert_eq!(
        decision,
        FallbackFenceDecision {
            fence: fence2,
            chain: 1,
            backoff_passes: RESEED_COOLDOWN_PASSES,
            successor_allowed: true,
            straddlers: 0,
            straddlers_at_least: false,
        },
        "no progress: the next successor waits one cooldown unit"
    );
    for pass in 0..RESEED_COOLDOWN_PASSES {
        assert_eq!(
            scene.adapter.successor_backoff_for(&first),
            Some(RESEED_COOLDOWN_PASSES - pass)
        );
        // Resolution only (no claim filed): the binding still
        // names the dead successor.
        let admitted = scene
            .fixture
            .admit_session_function(SESSION, "C_CreateObject");
        assert_eq!(
            scene
                .adapter
                .bind_admitted_key(&admitted)
                .expect("binds")
                .key,
            first.key,
            "no mint while the backoff stands (pass {pass})"
        );
        scene.adapter.tick_fallback_backoff();
    }
    assert_eq!(scene.adapter.successor_backoff_for(&first), None);
    let second = scene.attest_function("C_CreateObject");
    assert_eq!(
        second.key.incarnation,
        first.key.incarnation + 1,
        "the backoff ends: recoverable, never a permanent stop"
    );
    // A second unproductive successor doubles the wait.
    doom_unsealed_successor(&mut scene, second, fence2, 21);
    let fence3 = scene.adapter.consumed_through;
    let doubled = scene
        .adapter
        .fence_destroyed_proof(&second, fence3)
        .expect("second unproductive close");
    assert_eq!(
        (doubled.chain, doubled.backoff_passes),
        (2, 2 * RESEED_COOLDOWN_PASSES)
    );
    // The wait counts from this close, not from the pass clock's
    // origin: a close after 20 served passes still waits its full
    // 40, and stands until the last of them.
    assert_eq!(
        scene.adapter.successor_backoff_for(&second),
        Some(2 * RESEED_COOLDOWN_PASSES)
    );
    for _ in 1..doubled.backoff_passes {
        scene.adapter.tick_fallback_backoff();
    }
    assert_eq!(scene.adapter.successor_backoff_for(&second), Some(1));
    scene.adapter.tick_fallback_backoff();
    assert_eq!(scene.adapter.successor_backoff_for(&second), None);
    let third = scene.attest_function("C_CreateObject");
    assert_eq!(third.key.incarnation, second.key.incarnation + 1);
    // Progress resets the chain: the third successor validates a
    // birth (one seal succeeds), so its own death mints at once.
    let grant = SessionBirthGrant::scripted(
        third,
        BirthKind::AbsenceAppearance,
        fence3,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("third birth");
    let create = function_id("C_CreateObject");
    let call = begin_bytes(1, 9, create, 0);
    scene.ingest(&call);
    scene.ingest(&end_bytes(&call, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 90));
    scene.seal(&rebirth).expect("validated birth");
    assert!(scene.adapter.keys[&third.key].sealed_through > 0);
    doom_sealed_key(&mut scene, &rebirth, 22);
    let reset = scene
        .adapter
        .fence_destroyed_proof(&third, scene.adapter.consumed_through)
        .expect("productive successor's close");
    assert_eq!(
        (reset.chain, reset.backoff_passes),
        (0, 0),
        "progress resets"
    );
    let fourth = scene.attest_function("C_CreateObject");
    assert_eq!(fourth.key.incarnation, third.key.incarnation + 1);
}

/// Serving a Births pass is one clock step however many fallback
/// fences are retained (INV-2: one Births credit pays one unit,
/// never a walk of the marks). 100 retained fences, past the
/// 64-unit slice, with waits 0 to 6 (some served at once, several
/// standing at the same time): each pass rewrites no mark, moves
/// the clock by exactly one, and every wait reads exactly its
/// remainder; served waits withhold nothing.
#[test]
fn fallback_backoff_pass_is_one_step_over_many_retained_fences() {
    let (mut scene, proof, _) = fallback_fence_doomed_scene();
    const FENCES: u32 = 100;
    assert!(FENCES as usize > SCOPED_RECOVERY_SLICE);
    let wait_of = |index: u32| index % 7;
    let keys = (0..FENCES)
        .map(|index| JournalDomainKey {
            incarnation: proof.key.incarnation + 10 + index,
            ..proof.key
        })
        .collect::<Vec<_>>();
    for (index, key) in (0..FENCES).zip(&keys) {
        scene.adapter.death_marks.entry(*key).or_default().fallback = Some(FallbackFenceMark {
            fence: 1,
            chain: 1,
            expires_at: u64::from(wait_of(index)),
        });
    }
    let marks = format!("{:?}", scene.adapter.death_marks);
    for pass in 0..8u32 {
        let expected = (0..FENCES)
            .map(|index| Some(wait_of(index).saturating_sub(pass)).filter(|left| *left > 0))
            .collect::<Vec<_>>();
        let seen = keys
            .iter()
            .map(|key| scene.adapter.successor_backoff(*key))
            .collect::<Vec<_>>();
        assert_eq!(seen, expected, "pass {pass}: exact remainders");
        scene.adapter.tick_fallback_backoff();
        assert_eq!(scene.adapter.fallback_pass, u64::from(pass) + 1);
        assert_eq!(
            format!("{:?}", scene.adapter.death_marks),
            marks,
            "a pass visits and rewrites no retained mark"
        );
    }
}

#[test]
fn fallback_backoff_doubles_in_cooldown_units_and_stays_finite() {
    use crate::semantics_key_use::RESEED_COOLDOWN_PASSES as UNIT;
    let expected = [
        0,
        UNIT,
        2 * UNIT,
        4 * UNIT,
        8 * UNIT,
        16 * UNIT,
        UNIT * UNIT,
        UNIT * UNIT,
    ];
    for (chain, want) in expected.iter().enumerate() {
        assert_eq!(
            fallback_backoff_passes(chain as u32),
            *want,
            "chain {chain}"
        );
    }
    assert_eq!(fallback_backoff_passes(u32::MAX), UNIT * UNIT);
}

#[test]
fn object_journal_seal_time_exit_doom_mints_past_it() {
    // Joint re-entry after a seal-time doom: healthy tracking, a
    // fault void, same-key rebirth with post-void seals, then a
    // seal-time doom grounded in a dead frame (an exit
    // abandonment with corroborated negative evidence). The doom
    // is fresh (past the fence) and the key sealed past the
    // fence, yet a fresh incarnation still mints: the dead key
    // never seals again, births cut at the current frontier, and
    // claims gate conversion, so nothing re-examines the sealed
    // history. The doomed proof keeps refusing.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    use pkcs11_types::CkRv;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    let fence = scene.adapter.consumed_through;
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    scene.attest();
    let second = begin_bytes(1, 2, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene
        .seal_at(&rebirth, 8)
        .expect("same-key rebirth seals past the void");
    assert!(
        scene.adapter.keys[&proof.key].sealed_through > fence,
        "the rebirth seals past the old fence"
    );
    // Seal-time doom: an exit abandonment with corroborated
    // negative evidence, discovered at seal (no void).
    scene.attest_session_function(SESSION, "C_GetAttributeValue");
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(1, 3, getattr, 0);
    scene.ingest(&outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(1, 3, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let doom = scene
        .seal_at(&rebirth, 8)
        .expect_err("seal-time doom refuses");
    assert_eq!(doom.gap, JournalGap::DomainTainted);
    assert!(
        scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("doomed key")
            .refused,
        "the seal dooms the key on negative evidence"
    );
    // The dead binding mints past its fresh exit-grounded doom.
    let reborn = scene.attest_function("C_CreateObject");
    assert_ne!(
        reborn.key, proof.key,
        "re-entry mints past a fenced exit-grounded doom"
    );
    let grant = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        scene.adapter.consumed_through,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let third = begin_bytes(1, 4, create, 0);
    scene.ingest(&third);
    scene.ingest(&end_bytes(&third, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 80));
    let success = scene
        .seal_at(&rebirth, 8)
        .expect("the incarnation tracks past the doom");
    assert_eq!(success.prefix.settled().len(), 1);
    let stale = scene
        .seal_at(&bootstrap, 8)
        .expect_err("the doomed proof keeps refusing");
    assert_eq!(stale.gap, JournalGap::DomainTainted);
}

#[test]
fn object_journal_void_storm_stays_bounded_and_recovers() {
    // Joint re-entry under a void storm: repeated fault voids,
    // one dooming the tracked key mid-storm, complete inline with
    // no accumulation (no pending rejection, bounded keys, empty
    // claims) and the run recovers afterwards through a fresh
    // incarnation. Incarnations grow with dooms, never with voids.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    use pkcs11_types::CkRv;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let mut epoch = 7u64;
    for round in 0..10 {
        let thread = 10 + round as u64;
        if round == 5 {
            let getattr = function_id("C_GetAttributeValue");
            let outer = begin_bytes(thread, 1, getattr, 0);
            scene.ingest(&outer);
            assert_eq!(
                scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
                JournalDisposition::ReturnObserved
            );
            let abandon = abandon_bytes(thread, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
            assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
        } else {
            let staged = begin_bytes(thread, 1, create, 0);
            scene.ingest(&staged);
            scene.ingest(&end_bytes(&staged, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
        }
        let frontier = scene.adapter.consumed_frontier();
        let faulted = JournalAuditReceipt::scripted(
            epoch,
            epoch + 1,
            None,
            0,
            H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
            scene.closure_generation(),
        );
        let failure = scene
            .seal_explicit(
                &faulted,
                &bootstrap,
                frontier,
                SessionBirthEvidence::scripted_for_receipt(&bootstrap),
            )
            .expect_err("storm void voids");
        assert_eq!(failure.gap, JournalGap::FaultChanged);
        epoch += 1;
        assert!(
            scene.adapter.rejection_active.is_none() && scene.adapter.scoped_recovery.is_none(),
            "void {round} leaves no pending rejection"
        );
    }
    assert!(
        scene.adapter.keys.len() <= 3,
        "keys stay bounded across the storm: {}",
        scene.adapter.keys.len()
    );
    assert_eq!(
        scene.adapter.claim_counts, 0,
        "storm voids leave no queued claims"
    );
    assert!(
        scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("storm key")
            .refused,
        "the mid-storm doom stuck"
    );
    let fence = scene.adapter.consumed_through;
    let reborn = scene.attest_function("C_CreateObject");
    assert_ne!(
        reborn.key, proof.key,
        "re-entry mints a fresh incarnation after the storm"
    );
    let grant = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let staged = begin_bytes(7, 1, create, 0);
    scene.ingest(&staged);
    scene.ingest(&end_bytes(&staged, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 80));
    scene
        .seal_at(&rebirth, epoch)
        .expect("the run recovers after the storm");
}

#[test]
fn quarantine_end_establishing_function_set() {
    // Quarantine-end trigger set: creations, Find and attribute
    // reads carry new object proof; uses, destroys, mutations and
    // non-catalog lifecycle never mint.
    for name in [
        "C_CreateObject",
        "C_CopyObject",
        "C_GenerateKey",
        "C_GenerateKeyPair",
        "C_DeriveKey",
        "C_UnwrapKey",
        "C_FindObjects",
        "C_GetAttributeValue",
    ] {
        assert!(
            call_establishes_object_proof(function_id(name)),
            "{name} establishes object proof"
        );
    }
    for name in [
        "C_DestroyObject",
        "C_SignInit",
        "C_Sign",
        "C_GetObjectSize",
        "C_WrapKey",
        "C_SetAttributeValue",
        "C_SetOperationState",
        "C_EncapsulateKey",
        "C_DecapsulateKey",
        "C_OpenSession",
        "C_CloseSession",
        "C_FindObjectsInit",
        "C_FindObjectsFinal",
        "C_Login",
    ] {
        assert!(
            !call_establishes_object_proof(function_id(name)),
            "{name} never mints on its own"
        );
    }
}

#[test]
fn object_journal_quarantine_end_permanent_taint_mints_on_post_fence_create() {
    // Quarantine-end (image-level taint vs object-level proof): a
    // fault void fences the tracked key without dooming it, then a
    // genuine post-void contradiction (an END without a BEGIN)
    // taints the image permanently. A bare post-fence Sign still
    // refuses without minting, but a post-fence creation stages
    // (ingest admits establishing calls for fenced blocked
    // images) and mints a fresh incarnation: the old incarnation
    // ends at the mint, the taint lifts, the fresh birth at the
    // fence tracks in its own domain. The old proof keeps
    // refusing and below-fence births keep refusing: nothing
    // before the fence is re-proved.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    let failure = scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    let fence = scene.adapter.consumed_through;
    // Genuine post-void contradiction: an END for a never-begun
    // invocation taints permanently (no void-release record).
    let ghost = begin_bytes(9, 9, create, 0);
    assert_eq!(
        scene.ingest(&end_bytes(&ghost, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 90)),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin),
        "an END without a BEGIN contradicts"
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "the contradiction taints the image"
    );
    // A bare Sign refuses without minting: uses never end the
    // quarantine.
    let sign = begin_bytes(9, 10, function_id("C_Sign"), 0);
    assert_eq!(
        scene.ingest(&sign),
        JournalDisposition::Refused,
        "uses still refuse on a tainted image"
    );
    let admitted = scene.fixture.admit_function("C_Sign");
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted),
        "a bare Sign never mints past a permanent taint"
    );
    assert_eq!(scene.adapter.keys.len(), 1, "no mint without new proof");
    // A post-fence creation stages and mints.
    let second = begin_bytes(1, 2, create, 0);
    assert_eq!(
        scene.ingest(&second),
        JournalDisposition::BeginAdmitted,
        "establishing calls stage for a fenced blocked image"
    );
    assert_eq!(
        scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60)),
        JournalDisposition::EndStaged,
        "their terminals stage too"
    );
    let (staged_cut, staged_event) = {
        let staged = scene
            .adapter
            .open
            .values()
            .find(|entry| entry.begin_ordinal > fence)
            .expect("post-void staged entry");
        (
            staged.begin_ordinal,
            staged.end.expect("staged END").end.payload_base().event,
        )
    };
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    let reborn = scene
        .adapter
        .attest_key(&admitted)
        .expect("new proof mints past a permanent taint");
    assert_ne!(
        reborn.key, proof.key,
        "quarantine-end mints a fresh incarnation, never the blocked key"
    );
    assert_ne!(
        reborn.domain(),
        proof.domain(),
        "the incarnation tracks its own model domain"
    );
    scene
        .paired_admissions
        .insert(staged_cut, admitted.h0_ordinal());
    let counts = scene.adapter.joint_reentry_counts();
    assert_eq!(
        counts.quarantine_ends, 1,
        "one quarantine ended on new proof"
    );
    assert_eq!(counts.incarnations, 1, "the mint counts as an incarnation");
    let grant = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let success = scene
        .seal_at(&rebirth, 8)
        .expect("the incarnation tracks past the void");
    assert_eq!(success.prefix.settled().len(), 1);
    assert_eq!(success.prefix.domain(), reborn.domain());
    let stale = scene
        .seal_at(&bootstrap, 8)
        .expect_err("the ended proof keeps refusing");
    assert_eq!(stale.gap, JournalGap::DomainEnded);
    let low = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        fence - 1,
        scene.closure_generation(),
    );
    assert_eq!(
        BootstrapReceipt::attest(&scene.adapter, &low),
        Err(BirthRefusal::BelowVoidFence),
        "nothing before the fence is re-proved"
    );
}

#[test]
fn object_journal_quarantine_end_capable_doom_mints_on_post_fence_create() {
    // Quarantine-end past a capable doom: a void dooms the tracked
    // key on negative evidence grounded in a capable frame (a
    // non-exit abandonment), which the death rule never mints
    // past. A post-fence creation mints a fresh incarnation that
    // tracks in its own domain; the doomed proof keeps refusing.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SCOPE_LOST;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    use pkcs11_types::CkRv;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(1, 2, getattr, 0);
    scene.ingest(&outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    let failure = scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    assert!(
        scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("voided key")
            .refused,
        "the void dooms the key on negative evidence"
    );
    let fence = scene.adapter.consumed_through;
    let second = begin_bytes(1, 3, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    let (staged_cut, staged_event) = {
        let staged = scene
            .adapter
            .open
            .values()
            .find(|entry| entry.begin_ordinal > fence)
            .expect("post-void staged entry");
        (
            staged.begin_ordinal,
            staged.end.expect("staged END").end.payload_base().event,
        )
    };
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    let reborn = scene
        .adapter
        .attest_key(&admitted)
        .expect("new proof mints past a capable doom");
    assert_ne!(
        reborn.key, proof.key,
        "quarantine-end mints a fresh incarnation, never the doomed key"
    );
    scene
        .paired_admissions
        .insert(staged_cut, admitted.h0_ordinal());
    assert_eq!(
        scene.adapter.joint_reentry_counts().quarantine_ends,
        1,
        "one quarantine ended on new proof"
    );
    let grant = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let success = scene
        .seal_at(&rebirth, 8)
        .expect("the incarnation tracks past the void");
    assert_eq!(success.prefix.settled().len(), 1);
    assert_eq!(success.prefix.domain(), reborn.domain());
    let stale = scene
        .seal_at(&bootstrap, 8)
        .expect_err("the doomed proof keeps refusing");
    assert_eq!(stale.gap, JournalGap::DomainTainted);
}

/// A capable doom plus a void, then one post-fence pair: a use (a
/// staged `C_DestroyObject`, which proves nothing) and new object
/// proof (`C_CreateObject`), attested in stream order (`use_first`:
/// the use executed first). Returns the use's attribution under the
/// creation's key, both claim incarnations (use, creation), and the
/// quarantine-end count.
fn quarantine_end_stream_order(use_first: bool) -> (CallAttribution, (u32, u32), u64) {
    let (scene, used, reborn, fence) = quarantine_end_stream_scene(use_first);
    let destroy = function_id("C_DestroyObject");
    let entry = scene
        .adapter
        .open
        .values()
        .find(|entry| entry.begin_ordinal > fence && entry.function == destroy)
        .expect("post-void staged use");
    let live = scene.adapter.live_keys_for_image(entry.image);
    let attribution = scene
        .adapter
        .attribute_call(reborn.key, &shape_of_entry(entry), &live);
    (
        attribution,
        (used.key.incarnation, reborn.key.incarnation),
        scene.adapter.joint_reentry_counts().quarantine_ends,
    )
}

/// The scene of [`quarantine_end_stream_order`]: the adapter after
/// both attestations, the use's and the creation's claim proofs, and
/// the void's fence.
fn quarantine_end_stream_scene(
    use_first: bool,
) -> (Scene, JournalDomainProof, JournalDomainProof, u64) {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SCOPE_LOST;
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_CREATE, OBJECT_ACTION_DESTROY};
    use pkcs11_types::CkRv;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let outer = begin_bytes(1, 2, function_id("C_GetAttributeValue"), 0);
    scene.ingest(&outer);
    scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0));
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    let fence = scene.adapter.consumed_through;
    let destroy = function_id("C_DestroyObject");
    let mut gone = begin_bytes(1, 3, destroy, 0);
    put_u64(&mut gone, 88, 0x9090_9090_9090_9090);
    gone[126] = 1;
    scene.ingest(&gone);
    scene.ingest(&end_bytes(&gone, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 70));
    let second = begin_bytes(1, 4, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 80));
    let staged_event = |scene: &Scene, function: u32| {
        scene
            .adapter
            .open
            .values()
            .find(|entry| entry.begin_ordinal > fence && entry.function == function)
            .and_then(|entry| entry.end)
            .expect("post-void staged call")
            .end
            .payload_base()
            .event
    };
    let creation = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event(&scene, create));
    let usage = scene
        .fixture
        .admit_original_event("C_DestroyObject", staged_event(&scene, destroy));
    let (used, reborn) = if use_first {
        let used = scene.adapter.attest_key(&usage).expect("the use attests");
        let reborn = scene
            .adapter
            .attest_key(&creation)
            .expect("new proof attests");
        (used, reborn)
    } else {
        let reborn = scene
            .adapter
            .attest_key(&creation)
            .expect("new proof attests");
        let used = scene.adapter.attest_key(&usage).expect("the use attests");
        (used, reborn)
    };
    (scene, used, reborn, fence)
}

/// The staging rule's predicate, both stream orders: only a claim on
/// the dead predecessor while a later incarnation is live is the
/// predecessor's; the live successor's own claims (the creation,
/// and a use after it) never are.
#[test]
fn object_journal_predecessor_claimed_only_below_a_live_successor() {
    let (scene, used, reborn, _) = quarantine_end_stream_scene(true);
    assert_eq!(
        (
            scene.adapter.predecessor_claimed(&used),
            scene.adapter.predecessor_claimed(&reborn),
        ),
        (true, false),
        "a use before the proof is the predecessor's; the proof is the successor's"
    );
    let (scene, used, reborn, _) = quarantine_end_stream_scene(false);
    assert_eq!(
        (
            scene.adapter.predecessor_claimed(&used),
            scene.adapter.predecessor_claimed(&reborn),
        ),
        (false, false),
        "after the proof, every claim is the live successor's"
    );
}

/// Fail closed without a predecessor relation: retiring (or
/// releasing) the successor's own admission under its own proof
/// reports `Orphaned` and refuses, so the caller fails the step
/// instead of mis-filing the successor's call under the predecessor.
/// (Direct-admit poses never match staged originals token-wise, so
/// the entry-touching orphan arms live at the staging seam; this arm
/// returns before consulting any entry.)
#[test]
fn object_journal_predecessor_retire_without_predecessor_fails_closed() {
    let (mut scene, _, reborn, fence) = quarantine_end_stream_scene(true);
    assert!(!scene.adapter.predecessor_claimed(&reborn));
    let create = function_id("C_CreateObject");
    let event = scene
        .adapter
        .open
        .values()
        .find(|entry| entry.begin_ordinal > fence && entry.function == create)
        .and_then(|entry| entry.end)
        .expect("post-void staged call")
        .end
        .payload_base()
        .event;
    let creation = scene.fixture.admit_original_event("C_CreateObject", event);
    assert_eq!(
        scene
            .adapter
            .retire_predecessor_original(&creation, &reborn),
        PredecessorRetireOutcome::Orphaned,
    );
    assert!(
        !scene
            .adapter
            .release_orphaned_predecessor_original(&creation, &reborn),
    );
}

/// Healthy twin of the delayed-END split: when no open entry exists
/// at all (a taint, void or disposal already released it, or it
/// converted), retirement still reports `NothingRetained` and the
/// release refuses — the delayed-END `Orphaned` arm must not swallow
/// genuine absence. Kills the unconditional-orphan (N6) mutant.
#[test]
fn object_journal_predecessor_retire_without_open_entry_reports_nothing_retained() {
    let (mut scene, used, _, fence) = quarantine_end_stream_scene(true);
    assert!(scene.adapter.predecessor_claimed(&used));
    let create = function_id("C_CreateObject");
    let (native, event) = scene
        .adapter
        .open
        .iter()
        .find(|(_, entry)| entry.begin_ordinal > fence && entry.function == create)
        .map(|(native, entry)| {
            (
                *native,
                entry
                    .end
                    .expect("post-void staged call")
                    .end
                    .payload_base()
                    .event,
            )
        })
        .expect("post-void staged call");
    let creation = scene.fixture.admit_original_event("C_CreateObject", event);
    scene.adapter.take_open(native).expect("open entry taken");
    assert_eq!(
        scene.adapter.retire_predecessor_original(&creation, &used),
        PredecessorRetireOutcome::NothingRetained,
        "no open entry at all is genuine absence, not an orphan"
    );
    assert!(
        !scene
            .adapter
            .release_orphaned_predecessor_original(&creation, &used),
        "nothing retained means nothing to release"
    );
}

/// Quarantine-end keeps stream order, reversed-order twins. A use
/// that executed before the new proof binds the dead predecessor
/// (incarnation 0) and the successor never attributes it (`Sibling`:
/// solely dead-claimed), as the older destroy-then-recreate rule
/// pins; a later proof never back-dates an earlier call. The same
/// use after the proof binds the live successor and is its own.
#[test]
fn object_journal_quarantine_end_claims_follow_stream_order() {
    assert_eq!(
        quarantine_end_stream_order(true),
        (CallAttribution::Sibling, (0, 1), 1),
        "a use before the proof stays on the dead predecessor"
    );
    assert_eq!(
        quarantine_end_stream_order(false),
        (CallAttribution::Mine, (1, 1), 1),
        "a use after the proof binds the successor"
    );
}

#[test]
fn object_journal_quarantine_end_sign_never_mints_without_new_proof() {
    // The honest-unknown shape: a capable doom plus a void, then
    // steady Signs only. Every bind returns the same dead key,
    // seals keep refusing, nothing mints, nothing lifts.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SCOPE_LOST;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    use pkcs11_types::CkRv;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(1, 2, getattr, 0);
    scene.ingest(&outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    for sequence in 3..6 {
        let sign = begin_bytes(1, sequence, function_id("C_Sign"), 0);
        scene.ingest(&sign);
        let again = scene.attest_function("C_Sign");
        assert_eq!(
            again.key, proof.key,
            "steady Signs rebind the dead key, never a mint"
        );
    }
    assert_eq!(scene.adapter.keys.len(), 1, "no mint without new proof");
    assert_eq!(
        scene.adapter.joint_reentry_counts().quarantine_ends,
        0,
        "uses never end a quarantine"
    );
    let stale = scene
        .seal_at(&bootstrap, 8)
        .expect_err("the doomed proof keeps refusing");
    assert_eq!(stale.gap, JournalGap::DomainTainted);
}

#[test]
fn object_journal_quarantine_end_destroy_alone_never_mints() {
    // Destroy proves nothing: a post-fence destroy alone never
    // mints, while the follow-up creation does. Destroyed objects
    // stay destroyed; only re-created ones re-prove.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SCOPE_LOST;
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_CREATE, OBJECT_ACTION_DESTROY};
    use pkcs11_types::CkRv;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(1, 2, getattr, 0);
    scene.ingest(&outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    let fence = scene.adapter.consumed_through;
    let destroy = function_id("C_DestroyObject");
    let mut gone = begin_bytes(1, 3, destroy, 0);
    put_u64(&mut gone, 88, 0x9090_9090_9090_9090);
    gone[126] = 1;
    scene.ingest(&gone);
    scene.ingest(&end_bytes(&gone, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 70));
    let (_, destroy_event) = {
        let staged = scene
            .adapter
            .open
            .values()
            .find(|entry| entry.begin_ordinal > fence)
            .expect("post-void staged destroy");
        (
            staged.begin_ordinal,
            staged.end.expect("staged END").end.payload_base().event,
        )
    };
    let admitted = scene
        .fixture
        .admit_original_event("C_DestroyObject", destroy_event);
    let bound = scene
        .adapter
        .attest_key(&admitted)
        .expect("a destroy binds its key");
    assert_eq!(
        bound.key, proof.key,
        "a destroy alone never mints, even with staged proof"
    );
    assert_eq!(
        scene.adapter.joint_reentry_counts().quarantine_ends,
        0,
        "destroys never end a quarantine"
    );
    let second = begin_bytes(1, 4, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 80));
    let (staged_cut, staged_event) = {
        let staged = scene
            .adapter
            .open
            .values()
            .find(|entry| entry.begin_ordinal > fence && entry.function == create)
            .expect("post-void staged creation");
        (
            staged.begin_ordinal,
            staged.end.expect("staged END").end.payload_base().event,
        )
    };
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    let reborn = scene
        .adapter
        .attest_key(&admitted)
        .expect("the re-creation mints");
    assert_ne!(reborn.key, proof.key, "re-created objects re-prove");
    scene
        .paired_admissions
        .insert(staged_cut, admitted.h0_ordinal());
}

#[test]
fn object_journal_quarantine_end_requires_void_fence() {
    // No void, no quarantine-end: a permanent taint with nothing
    // fenced stays stuck even for establishing calls.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let ghost = begin_bytes(9, 9, create, 0);
    assert_eq!(
        scene.ingest(&end_bytes(&ghost, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 90)),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin),
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "the contradiction taints the image"
    );
    let second = begin_bytes(1, 2, create, 0);
    assert_eq!(
        scene.ingest(&second),
        JournalDisposition::Refused,
        "nothing stages without a void fence"
    );
    let admitted = scene.fixture.admit_function("C_CreateObject");
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted),
        "no void, no mint"
    );
    assert_eq!(scene.adapter.keys.len(), 1);
    let stale = scene
        .seal(&bootstrap)
        .expect_err("the tainted proof keeps refusing");
    assert_eq!(stale.gap, JournalGap::ImageTainted);
}

#[test]
fn object_journal_quarantine_end_live_sibling_blocks_mint() {
    // Uniform sibling rule: a capable-doomed binding beside a live
    // unfenced registered sibling refuses its establishing mint
    // as ImageSealed, so the fresh incarnation never coexists
    // with a sibling still sealing sole-key history.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SCOPE_LOST;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    use pkcs11_types::CkRv;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    let fence = scene.adapter.consumed_through;
    // A sibling binds past the fenced key and seals: live,
    // registered, unfenced.
    let staged = begin_bytes(2, 1, create, 0);
    scene.ingest(&staged);
    scene.ingest(&end_bytes(&staged, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let mut other = AttestationFixture::new(image_default());
    let (sibling_cut, sibling_event) = {
        let staged = scene
            .adapter
            .open
            .values()
            .find(|entry| entry.begin_ordinal > fence)
            .expect("post-void staged sibling entry");
        (
            staged.begin_ordinal,
            staged.end.expect("staged END").end.payload_base().event,
        )
    };
    let admitted = other.admit_original_event("C_CreateObject", sibling_event);
    let sibling = scene
        .adapter
        .attest_key(&admitted)
        .expect("a sibling binds past a void-fenced sibling");
    assert_ne!(sibling.key, proof.key);
    scene
        .paired_admissions
        .insert(sibling_cut, admitted.h0_ordinal());
    let grant = SessionBirthGrant::scripted(
        sibling,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let born = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence birth attests");
    scene.seal_at(&born, 8).expect("the sibling seals");
    // The fenced key rebirths, then dooms capable at seal time.
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    scene.attest();
    let second = begin_bytes(1, 2, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    scene
        .seal_at(&rebirth, 8)
        .expect("same-key rebirth seals past the void");
    scene.attest_session_function(SESSION, "C_GetAttributeValue");
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(1, 3, getattr, 0);
    scene.ingest(&outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(1, 3, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let doom = scene
        .seal_at(&rebirth, 8)
        .expect_err("seal-time doom refuses");
    assert_eq!(doom.gap, JournalGap::DomainTainted);
    // New proof for the doomed binding refuses: the live
    // unfenced sibling holds the image. The newest staged
    // creation pairs (older staged creations belong to earlier
    // seals).
    let third = begin_bytes(1, 4, create, 0);
    scene.ingest(&third);
    scene.ingest(&end_bytes(&third, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 80));
    let newest = scene
        .adapter
        .open
        .values()
        .filter(|entry| entry.begin_ordinal > fence && entry.function == create)
        .map(|entry| {
            (
                entry.begin_ordinal,
                entry.end.expect("staged END").end.payload_base().event,
            )
        })
        .max_by_key(|(cut, _)| *cut)
        .expect("newest staged creation");
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", newest.1);
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageSealed),
        "a live unfenced sibling blocks the quarantine mint"
    );
    assert!(
        !scene.adapter.keys.keys().any(|key| {
            key.incarnation > 0 && key.caller == proof.key.caller && key.router == proof.key.router
        }),
        "no incarnation mints beside a live sibling"
    );
}

#[test]
fn object_journal_quarantine_end_storm_stays_bounded() {
    // Repeated void + permanent-taint + establishing cycles mint
    // exactly one incarnation each, keep exactly one live, and
    // track after every cycle.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let mut prev = proof;
    for round in 0..5 {
        let epoch = 7 + round as u64;
        let thread = 10 + round as u64;
        let frontier = scene.adapter.consumed_frontier();
        let faulted = JournalAuditReceipt::scripted(
            epoch,
            epoch + 1,
            None,
            0,
            H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
            scene.closure_generation(),
        );
        scene
            .seal_explicit(
                &faulted,
                &bootstrap,
                frontier,
                SessionBirthEvidence::scripted_for_receipt(&bootstrap),
            )
            .expect_err("storm void voids");
        let fence = scene.adapter.consumed_through;
        let ghost = begin_bytes(thread + 20, 1, create, 0);
        assert_eq!(
            scene.ingest(&end_bytes(&ghost, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 90)),
            JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin),
            "round {round} taints permanently"
        );
        let staged = begin_bytes(thread, 1, create, 0);
        assert_eq!(
            scene.ingest(&staged),
            JournalDisposition::BeginAdmitted,
            "round {round} stages its proof"
        );
        scene.ingest(&end_bytes(&staged, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
        let (staged_cut, staged_event) = {
            let staged = scene
                .adapter
                .open
                .values()
                .find(|entry| entry.begin_ordinal > fence)
                .expect("post-void staged entry");
            (
                staged.begin_ordinal,
                staged.end.expect("staged END").end.payload_base().event,
            )
        };
        let admitted = scene
            .fixture
            .admit_original_event("C_CreateObject", staged_event);
        let minted = scene
            .adapter
            .attest_key(&admitted)
            .expect("round mints on new proof");
        assert_ne!(
            minted.key, prev.key,
            "round {round} mints a fresh incarnation"
        );
        prev = minted;
        scene
            .paired_admissions
            .insert(staged_cut, admitted.h0_ordinal());
        let grant = SessionBirthGrant::scripted(
            minted,
            BirthKind::AbsenceAppearance,
            fence,
            scene.closure_generation(),
        );
        let rebirth =
            BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence birth attests");
        scene
            .seal_at(&rebirth, epoch + 1)
            .expect("the round tracks after its mint");
    }
    assert_eq!(
        scene.adapter.keys.len(),
        6,
        "one incarnation per void, never more"
    );
    assert_eq!(
        scene.adapter.joint_reentry_counts().quarantine_ends,
        5,
        "every round ended its quarantine on new proof"
    );
}

#[test]
fn object_journal_quarantine_end_mint_needs_only_global_fence() {
    // Global fence: a post-void mint stays unfenced (newborns
    // inherit nothing — the death rule keeps its per-void-era
    // brake), yet its capable doom before the next void still
    // mints on new proof, scoped on the global fence. K0
    // exit-doomed by a void mints K1; K1 tracks, then dooms
    // capably at seal time with no further void; new proof
    // mints K2 on the global fence.
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_REASON_EXEC_EXIT, JOURNAL_REASON_SCOPE_LOST,
    };
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    use pkcs11_types::CkRv;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(1, 2, getattr, 0);
    scene.ingest(&outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    let fence = scene.adapter.consumed_through;
    // K1 mints on the exit doom and tracks.
    let second = begin_bytes(1, 3, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    let (staged_cut, staged_event) = {
        let staged = scene
            .adapter
            .open
            .values()
            .find(|entry| entry.begin_ordinal > fence)
            .expect("post-void staged entry");
        (
            staged.begin_ordinal,
            staged.end.expect("staged END").end.payload_base().event,
        )
    };
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    let reborn = scene
        .adapter
        .attest_key(&admitted)
        .expect("an exit doom mints");
    assert_ne!(reborn.key, proof.key, "K1 mints past the exit doom");
    assert_eq!(
        scene.adapter.keys[&reborn.key].void_fence, 0,
        "newborn keys start unfenced"
    );
    scene
        .paired_admissions
        .insert(staged_cut, admitted.h0_ordinal());
    let grant = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    scene.seal_at(&rebirth, 8).expect("K1 tracks past the void");
    // K1 dooms capably at seal time, with no further void.
    scene.attest_session_function(SESSION, "C_GetAttributeValue");
    let outer = begin_bytes(1, 4, getattr, 0);
    scene.ingest(&outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(1, 4, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let doom = scene
        .seal_at(&rebirth, 8)
        .expect_err("seal-time doom refuses");
    assert_eq!(doom.gap, JournalGap::DomainTainted);
    // New proof mints K2 on the inherited fence.
    let third = begin_bytes(1, 5, create, 0);
    scene.ingest(&third);
    scene.ingest(&end_bytes(&third, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 80));
    let (staged_cut, staged_event) = scene
        .adapter
        .open
        .values()
        .filter(|entry| entry.begin_ordinal > fence && entry.function == create)
        .map(|entry| {
            (
                entry.begin_ordinal,
                entry.end.expect("staged END").end.payload_base().event,
            )
        })
        .max_by_key(|(cut, _)| *cut)
        .expect("newest staged creation");
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    let reborn2 = scene
        .adapter
        .attest_key(&admitted)
        .expect("new proof mints past a fenced capable doom");
    assert_ne!(reborn2.key, reborn.key, "K2 mints past K1's doom");
    scene
        .paired_admissions
        .insert(staged_cut, admitted.h0_ordinal());
    let grant = SessionBirthGrant::scripted(
        reborn2,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth2 = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    scene
        .seal_at(&rebirth2, 8)
        .expect("K2 tracks past the doom");
}

#[test]
fn object_journal_quarantine_end_sibling_needs_only_global_fence() {
    // An F1-born sibling stays unfenced, yet its own capable
    // doom before the next void still mints on new proof,
    // scoped on the global fence. K0 fenced by a void
    // authorizes S0; S0 tracks, then dooms capably at seal time
    // with no further void; new proof mints S0's next
    // incarnation.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SCOPE_LOST;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    use pkcs11_types::CkRv;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    let fence = scene.adapter.consumed_through;
    // S0 binds past the fenced key and tracks.
    let staged = begin_bytes(2, 1, create, 0);
    scene.ingest(&staged);
    scene.ingest(&end_bytes(&staged, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let mut other = AttestationFixture::new(image_default());
    let (sibling_cut, sibling_event) = {
        let staged = scene
            .adapter
            .open
            .values()
            .find(|entry| entry.begin_ordinal > fence)
            .expect("post-void staged sibling entry");
        (
            staged.begin_ordinal,
            staged.end.expect("staged END").end.payload_base().event,
        )
    };
    let admitted = other.admit_original_event("C_CreateObject", sibling_event);
    let sibling = scene
        .adapter
        .attest_key(&admitted)
        .expect("a sibling binds past a void-fenced sibling");
    assert_eq!(
        scene.adapter.keys[&sibling.key].void_fence, 0,
        "newborn keys start unfenced"
    );
    scene
        .paired_admissions
        .insert(sibling_cut, admitted.h0_ordinal());
    let grant = SessionBirthGrant::scripted(
        sibling,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let born = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence birth attests");
    scene.seal_at(&born, 8).expect("the sibling tracks");
    // S0 dooms capably at seal time, with no further void. The
    // doom admission pairs to the staged BEGIN through S0's own
    // fixture (abandoned calls never complete, so the BEGIN's
    // derived event pairs, as prepare_claims does).
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(9, 1, getattr, 0);
    scene.ingest(&outer);
    let record =
        p11scope_ebpf_common::object_journal::decode_journal_record(&outer, &scene.descriptors)
            .expect("doom BEGIN decodes");
    let p11scope_ebpf_common::object_journal::JournalRecord::Begin(native) = record else {
        panic!("doom BEGIN input");
    };
    let doom_admitted =
        other.admit_original_event("C_GetAttributeValue", original_for_validated_begin(&native));
    scene
        .adapter
        .attest_key(&doom_admitted)
        .expect("doom groundwork attests");
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(9, 1, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let doom = scene.seal_at(&born, 8).expect_err("seal-time doom refuses");
    assert_eq!(doom.gap, JournalGap::DomainTainted);
    // New proof for S0's binding mints its next incarnation.
    let third = begin_bytes(2, 2, create, 0);
    scene.ingest(&third);
    scene.ingest(&end_bytes(&third, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 80));
    let (staged_cut, staged_event) = scene
        .adapter
        .open
        .values()
        .filter(|entry| entry.begin_ordinal > fence && entry.function == create)
        .map(|entry| {
            (
                entry.begin_ordinal,
                entry.end.expect("staged END").end.payload_base().event,
            )
        })
        .max_by_key(|(cut, _)| *cut)
        .expect("newest staged creation");
    let admitted = other.admit_original_event("C_CreateObject", staged_event);
    let reborn = scene
        .adapter
        .attest_key(&admitted)
        .expect("new proof mints past a fenced capable doom");
    assert_ne!(
        reborn.key, sibling.key,
        "S0's binding mints a fresh incarnation"
    );
    // Production H0 tokens come from one global allocator; the two
    // test fixtures split the space, so advance the scene
    // watermark past the sibling's admissions for H3 coverage.
    for _ in 0..3 {
        scene.fixture.admit_function("C_Sign");
    }
    scene
        .paired_admissions
        .insert(staged_cut, admitted.h0_ordinal());
    let grant = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    scene
        .seal_at(&rebirth, 8)
        .expect("the incarnation tracks past the doom");
}

#[test]
fn seal_abandoned_getattributes_disposes_per_call_and_key_continues() {
    // Fix7: an exit-time unbounded abandonment of an effect-free
    // GetAttributes read disposes per-call with a named loss gap
    // instead of dooming the whole key: the seal succeeds, the
    // converted read stays held, the key stays live, and a later
    // read on the same key binds.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function_n("C_GetAttributeValue", 3);
    let getattr = function_id("C_GetAttributeValue");
    scene.ingest(&begin_bytes(1, 1, getattr, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("open converts");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    scene.ingest(&begin_bytes(1, 2, getattr, 0));
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let before = scene.model.project().gap(super::ObjectGap::OutcomeLost);
    let success = scene
        .seal(&bootstrap)
        .expect("effect-free abandonment disposes per-call, key seals");
    assert!(
        success.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: super::ObjectGap::OutcomeLost
            }
        )),
        "the per-call disposal names its loss gap: {:?}",
        success.effects.effects
    );
    assert!(
        success.prefix.settled().is_empty(),
        "the disposed call settles nothing"
    );
    assert_eq!(success.prefix.open_keys().len(), 1);
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    assert_eq!(
        scene.model.project().gap(super::ObjectGap::OutcomeLost) - before,
        1,
        "one disposed call names one loss gap"
    );
    assert!(
        !scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the key stays live after an effect-free abandonment"
    );
    scene.ingest(&begin_bytes(1, 3, getattr, 0));
    scene
        .seal(&bootstrap)
        .expect("later read binds on the live key");
    assert_eq!(scene.model.project().usage.pending_calls, 2);
    assert!(
        !scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "no refusal sticks for an effect-free abandonment"
    );
}

/// Randomized mixtures of effect-free read abandonments (reason,
/// conversion order, corroborated return value or none) on one key:
/// I2 -- the key is refused exactly when some abandoned call's
/// observed return carries negative authority; otherwise every
/// abandonment disposes per call with exactly one named loss gap, the
/// healthy calls stay held and no refusal sticks.
#[test]
fn seal_mixed_read_abandonments_refuse_exactly_on_negative_evidence() {
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_REASON_ENTRY_COLLISION, JOURNAL_REASON_EXEC_EXIT,
    };
    use pkcs11_types::CkRv;
    let returns = [
        None,
        Some(CkRv::OK.0),
        Some(CkRv::BUFFER_TOO_SMALL.0),
        Some(CkRv::FUNCTION_FAILED.0),
        Some(CkRv::SESSION_HANDLE_INVALID.0),
        Some(CkRv::OBJECT_HANDLE_INVALID.0),
        Some(CkRv::CRYPTOKI_NOT_INITIALIZED.0),
    ];
    let getattr = function_id("C_GetAttributeValue");
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = |bound: u64| {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % bound
    };
    let (mut doomed_cases, mut disposed_cases) = (0, 0);
    for case in 0..96 {
        let calls = 1 + next(4);
        let converted = next(2) == 0;
        let mut scene = Scene::new(image_default());
        let proof = scene.attest_function_n("C_GetAttributeValue", calls as usize + 1);
        let mut begins = Vec::new();
        for sequence in 1..=calls {
            let begin = begin_bytes(1, sequence, getattr, 0);
            scene.ingest(&begin);
            begins.push(begin);
        }
        let bootstrap = scene.bootstrap(proof, 0);
        if converted {
            scene.seal(&bootstrap).expect("opens convert");
        }
        let (mut abandoned, mut negative) = (0u64, false);
        for (index, begin) in begins.iter().enumerate() {
            if next(3) == 0 {
                continue;
            }
            let sequence = index as u64 + 1;
            let returned = returns[next(returns.len() as u64) as usize];
            if let Some(rv) = returned {
                assert_eq!(
                    scene.ingest_ordinary(ordinary_for(begin, rv)),
                    JournalDisposition::ReturnObserved,
                    "case {case}"
                );
                negative |= !crate::semantics_objects::state::return_leaves_no_lifecycle_effect(
                    getattr, rv,
                );
            }
            let reason = if next(2) == 0 {
                JOURNAL_REASON_EXEC_EXIT
            } else {
                JOURNAL_REASON_ENTRY_COLLISION
            };
            let abandon = abandon_bytes(1, sequence, reason, (COOKIE, EXEC));
            assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
            abandoned += 1;
        }
        // New history so the seal is never a vacant repeat.
        scene.ingest(&begin_bytes(1, calls + 1, getattr, 0));
        let before = scene.model.project().gap(super::ObjectGap::OutcomeLost);
        let outcome = scene.seal(&bootstrap);
        let refused = scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("sealed key")
            .refused;
        assert_eq!(refused, negative, "case {case}: {outcome:?}");
        if negative {
            assert!(outcome.is_err(), "case {case}");
            doomed_cases += 1;
            continue;
        }
        disposed_cases += usize::from(abandoned > 0);
        outcome.unwrap_or_else(|failure| panic!("case {case}: {failure:?}"));
        assert_eq!(
            scene.model.project().gap(super::ObjectGap::OutcomeLost) - before,
            abandoned,
            "case {case}: one named loss gap per disposed call"
        );
        assert_eq!(
            scene.model.project().usage.pending_calls as u64,
            calls + 1 - abandoned,
            "case {case}: healthy calls stay held"
        );
    }
    assert!(
        doomed_cases > 0 && disposed_cases > 0,
        "both outcomes exercised"
    );
}

#[test]
fn seal_converted_getattributes_abandonment_disposes_and_key_continues() {
    // Fix7 converted twin: an unbounded abandonment staged on an
    // already-converted GetAttributes read releases its model
    // ticket per-call (no whole-key doom) while the key keeps
    // sealing.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function_n("C_GetAttributeValue", 3);
    let getattr = function_id("C_GetAttributeValue");
    scene.ingest(&begin_bytes(1, 1, getattr, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("open converts");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    scene.ingest(&begin_bytes(1, 2, getattr, 0));
    let success = scene
        .seal(&bootstrap)
        .expect("converted effect-free abandonment disposes per-call");
    assert_eq!(
        scene.model.project().usage.pending_calls,
        1,
        "one ticket released, one converted"
    );
    assert!(
        success.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: super::ObjectGap::OutcomeLost
            }
        )),
        "the per-call disposal names its loss gap: {:?}",
        success.effects.effects
    );
    assert!(
        !scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the key keeps sealing after a converted effect-free abandonment"
    );
    scene.ingest(&begin_bytes(1, 3, getattr, 0));
    scene
        .seal(&bootstrap)
        .expect("later read binds on the live key");
}

#[test]
fn seal_abandoned_wrapkey_disposes_per_call() {
    // Fix7: C_WrapKey is a pure-read Access (it reads two keys and
    // emits bytes without mutating stored or operation state), so
    // its abandonment disposes per-call while the key keeps
    // sealing.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function_n("C_WrapKey", 3);
    let wrap = function_id("C_WrapKey");
    scene.ingest(&begin_bytes(1, 1, wrap, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("open converts");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    scene.ingest(&begin_bytes(1, 2, wrap, 0));
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let before = scene.model.project().gap(super::ObjectGap::OutcomeLost);
    scene
        .seal(&bootstrap)
        .expect("pure-read Access abandonment disposes per-call");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    assert_eq!(
        scene.model.project().gap(super::ObjectGap::OutcomeLost) - before,
        1,
        "one disposed call names one loss gap"
    );
    assert!(
        !scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the key stays live after a pure-read Access abandonment"
    );
    scene.ingest(&begin_bytes(1, 3, wrap, 0));
    scene
        .seal(&bootstrap)
        .expect("later call binds on the live key");
}

#[test]
fn seal_abandoned_getobjectsize_disposes_per_call() {
    // Fix7: C_GetObjectSize is a pure size query (the model does
    // not even count it as a key use), so its abandonment
    // disposes per-call while the key keeps sealing.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function_n("C_GetObjectSize", 3);
    let size = function_id("C_GetObjectSize");
    scene.ingest(&begin_bytes(1, 1, size, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("open converts");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    scene.ingest(&begin_bytes(1, 2, size, 0));
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let before = scene.model.project().gap(super::ObjectGap::OutcomeLost);
    scene
        .seal(&bootstrap)
        .expect("size-query abandonment disposes per-call");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    assert_eq!(
        scene.model.project().gap(super::ObjectGap::OutcomeLost) - before,
        1,
        "one disposed call names one loss gap"
    );
    assert!(
        !scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the key stays live after a size-query abandonment"
    );
    scene.ingest(&begin_bytes(1, 3, size, 0));
    scene
        .seal(&bootstrap)
        .expect("later call binds on the live key");
}

#[test]
fn seal_abandoned_signinit_still_dooms_key() {
    // Fix7 guard: C_SignInit establishes session operation state
    // (a later Sign on the same session depends on it), so its
    // abandonment is not effect-free and still dooms the whole
    // key (fail closed).
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_SignInit");
    let init = function_id("C_SignInit");
    scene.ingest(&begin_bytes(1, 1, init, 0));
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("operation-establishing abandonment still dooms");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    assert!(
        scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the operation-establishing abandonment keeps its permanent refusal"
    );
}

#[test]
fn seal_abandoned_setoperationstate_still_dooms_key() {
    // Fix7 guard: C_SetOperationState imports saved operation
    // state into the session (an OperationImport mutation), so
    // its abandonment still dooms the whole key (fail closed).
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_SetOperationState");
    let restore = function_id("C_SetOperationState");
    scene.ingest(&begin_bytes(1, 1, restore, 0));
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("operation-import abandonment still dooms");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    assert!(
        scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the operation-import abandonment keeps its permanent refusal"
    );
}

#[test]
fn seal_abandoned_digestkey_still_dooms_key() {
    // Fix7 guard: C_DigestKey feeds its key into the session
    // digest operation (an operation-state mutation), so its
    // abandonment still dooms the whole key (fail closed).
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_DigestKey");
    let feed = function_id("C_DigestKey");
    scene.ingest(&begin_bytes(1, 1, feed, 0));
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("operation-feeding abandonment still dooms");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    assert!(
        scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the operation-feeding abandonment keeps its permanent refusal"
    );
}

#[test]
fn void_with_staged_getattributes_abandonment_preserves_key_and_rebirths() {
    // Fix7 preserve twin: a void wiping a staged effect-free
    // GetAttributes abandonment preserves no doom and taints no
    // image — the fence suffices for pure reads, so the key
    // rebirths above the fence and a later read binds.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_GetAttributeValue");
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(1, 1, getattr, 0);
    scene.ingest(&outer);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    let failure = scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    assert!(
        !scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("voided key")
            .refused,
        "the void preserves no doom for an effect-free abandonment"
    );
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "the void taints no image for an effect-free abandonment"
    );
    // The key rebirths above the fence and a later read binds.
    let fence = scene.adapter.consumed_through;
    let reproof = scene.attest_function("C_GetAttributeValue");
    assert_eq!(reproof, proof);
    scene.ingest(&begin_bytes(1, 2, getattr, 0));
    let grant = SessionBirthGrant::scripted(
        reproof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    scene
        .seal_at(&rebirth, 8)
        .expect("post-void rebirth binds the later read");
    assert!(
        !scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("rebound key")
            .refused,
        "the rebirth keeps the key live"
    );
}

/// The void preservation twins of the per-call evidence rule: a staged
/// effect-free abandonment whose corroborating ordinary return already
/// proved a lifecycle negative is not neutral, so the void keeps the
/// key's doom; the clean-return twin keeps the key live.
#[test]
fn void_with_corroborated_negative_read_abandonment_dooms_key() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
    use pkcs11_types::CkRv;
    for (rv, doomed) in [
        (CkRv::OK.0, false),
        (CkRv::SESSION_HANDLE_INVALID.0, true),
        (CkRv::OBJECT_HANDLE_INVALID.0, true),
        (CkRv::CRYPTOKI_NOT_INITIALIZED.0, true),
    ] {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest_function("C_GetAttributeValue");
        let getattr = function_id("C_GetAttributeValue");
        let outer = begin_bytes(1, 1, getattr, 0);
        scene.ingest(&outer);
        assert_eq!(
            scene.ingest_ordinary(ordinary_for(&outer, rv)),
            JournalDisposition::ReturnObserved
        );
        let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
        assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
        let bootstrap = scene.bootstrap(proof, 0);
        let frontier = scene.adapter.consumed_frontier();
        let faulted = JournalAuditReceipt::scripted(
            7,
            8,
            None,
            0,
            H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
            scene.closure_generation(),
        );
        let failure = scene
            .seal_explicit(
                &faulted,
                &bootstrap,
                frontier,
                SessionBirthEvidence::scripted_for_receipt(&bootstrap),
            )
            .expect_err("fault audit voids");
        assert_eq!(failure.gap, JournalGap::FaultChanged);
        let refused = scene
            .adapter
            .keys
            .get(&proof.key)
            .expect("voided key")
            .refused
            || scene.adapter.image_refused((COOKIE, EXEC));
        assert_eq!(refused, doomed, "rv={rv:#x}");
    }
}

#[test]
fn object_journal_conversion_capacity_refusal_propagates_effects() {
    // Carryover 10: a capacity refusal on the production conversion
    // path (model.begin inside the seal) publishes its invalidation
    // effects to the seal failure before anything further — admit()
    // must not drop them.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    // Shrink ONLY the model: the journal stages every begin, the
    // model holds two pending calls.
    scene.model = ObjectSemantics::with_limits(crate::semantics_objects::ObjectLimits {
        pending_calls: 2,
        ..crate::semantics_objects::ObjectLimits::policy()
    });
    let proof = scene.attest_calls(4);
    let create = function_id("C_CreateObject");
    // One creation settles first: its live view is what the later
    // refusal retires.
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 40));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("creation seals");
    assert_eq!(scene.model.project().usage.pending_calls, 0);
    // Three opens convert into two model slots: the third begin
    // refuses capacity on the conversion path.
    scene.ingest(&begin_bytes(1, 2, create, 0));
    scene.ingest(&begin_bytes(1, 3, create, 0));
    scene.ingest(&begin_bytes(1, 4, create, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("model capacity refuses the seal");
    assert_eq!(failure.gap, JournalGap::ModelRefused);
    assert!(
        failure.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Retired {
                reason: super::ObjectGap::PendingCapacity,
                ..
            }
        )),
        "conversion refusal reaches seal effects: {:?}",
        failure.effects.effects
    );
}

#[test]
fn object_journal_empty_resumption_waits_for_history() {
    // C2: a fault voids benign staged history; one unrelated
    // ordinary record then advances the frontier. Naming the void
    // fence with no new staged history certifies nothing, so the
    // resumption waits (BoundNotReady) instead of succeeding; new
    // staged history above the fence recovers.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    let fence = scene.adapter.consumed_through;
    let mut pad = ordinary_for(&begin, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let resume = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let waiting = scene
        .seal_at(&resume, 8)
        .expect_err("empty resumption waits for history");
    assert_eq!(waiting.gap, JournalGap::BoundNotReady);
    // Genuinely new staged history above the fence recovers. The
    // void cleared admission claims: re-attest for the new history.
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let recovered = scene.seal_at(&resume, 8).expect("new history recovers");
    assert_eq!(recovered.prefix.settled().len(), 1);
}

#[test]
fn object_journal_return_witness_binds_exact_invocation() {
    // C3: an ordinary CALL corroborates a staged BEGIN only for the
    // exact retained invocation: same image, same process, exact
    // entry-time agreement plus the scalar call identity. A foreign
    // process/image or a different entry instant never becomes the
    // bounded-loss upper cut.
    let mut scene = Scene::new(image_default());
    scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    let mut foreign_image = ordinary_for(&begin, 0);
    foreign_image.image.task_cookie += 1;
    assert_eq!(
        scene.ingest_ordinary(foreign_image),
        JournalDisposition::OrdinaryCounted
    );
    let mut foreign_process = ordinary_for(&begin, 0);
    foreign_process.pid_tgid ^= 0xFFFF_FFFF_0000_0000;
    assert_eq!(
        scene.ingest_ordinary(foreign_process),
        JournalDisposition::OrdinaryCounted
    );
    // Same return instant, different entry instant: not this call.
    let mut foreign_entry = ordinary_for(&begin, 0);
    foreign_entry.duration_ns = 50;
    assert_eq!(
        scene.ingest_ordinary(foreign_entry),
        JournalDisposition::OrdinaryCounted
    );
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&begin, 0)),
        JournalDisposition::ReturnObserved
    );

    // The same binding guards refused begins, end to end: a foreign
    // return leaves the bound unready instead of minting a
    // LostOutcome upper cut from another invocation.
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 1,
            thread_floors: 8,
            refused_begins: 8,
            domain_keys: 4,
            image_sightings: 8,
        },
    );
    let proof = scene.attest();
    scene.attest_session_function(0x1111_1111_1111_1111, "C_CreateObject");
    let mut first = begin_bytes(1, 1, create, 0);
    put_u64(&mut first, 80, 0x1111_1111_1111_1111);
    scene.ingest(&first);
    let second = begin_bytes(1, 2, create, 0);
    assert_eq!(
        scene.ingest(&second),
        JournalDisposition::BeginRefusedCapacity
    );
    let mut foreign = ordinary_for(&second, 0);
    foreign.image.exec_id ^= 0x0F0F_0F0F_0F0F_0F0F;
    assert_eq!(
        scene.ingest_ordinary(foreign),
        JournalDisposition::OrdinaryCounted
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let unready = scene
        .seal(&bootstrap)
        .expect_err("foreign witness leaves the bound unready");
    assert_eq!(unready.gap, JournalGap::BoundNotReady);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&second, 0)),
        JournalDisposition::ReturnObserved
    );
    // The frontier must cover the bound's authority before the seal
    // claims it.
    let mut pad = ordinary_for(&second, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    let bound = scene.seal(&bootstrap).expect("exact witness bounds");
    assert_eq!(bound.prefix.settled().len(), 1);
}

/// A refused invocation burns only its own exact admission. Keep
/// the retained call open so its H8 receipt names that admission
/// even when the refused call's bound moves the bootstrap floor.
fn retained_and_refused_claim_identity(refused_first: bool) {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    let mut second = begin_bytes(2, 1, create, 0);
    put_u64(&mut second, 48, ENTRY_NS + 1_000);
    scene.adapter.limits.open_calls = usize::from(!refused_first);
    scene.ingest(&first);
    scene.adapter.limits.open_calls = usize::from(refused_first);
    scene.ingest(&second);
    let refused = if refused_first { &first } else { &second };
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(refused, 0)),
        JournalDisposition::ReturnObserved
    );
    let mut pad = ordinary_for(refused, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    let bootstrap = scene.bootstrap(proof, 0);
    scene.prepare_claims();
    let expected = scene.paired_admissions[&if refused_first { 2 } else { 1 }];
    let seal = scene
        .seal(&bootstrap)
        .expect("bounded refusal with one retained open seals");
    assert_eq!(seal.prefix.settled().len(), 1);
    assert_eq!(
        seal.prefix.settled()[0].key.admission(),
        expected,
        "the refused call cannot burn the retained invocation's H0 admission"
    );
    assert_eq!(seal.prefix.open_keys().len(), 1);
}

#[test]
fn object_journal_c2_retained_then_refused_claim_identity() {
    retained_and_refused_claim_identity(false);
}

#[test]
fn object_journal_c2_refused_then_retained_claim_identity() {
    retained_and_refused_claim_identity(true);
}

#[test]
fn object_journal_c2_ambiguous_overlap_reversed_returns_keeps_claims() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    let mut second = begin_bytes(2, 1, create, 0);
    second[24..32].copy_from_slice(&first[24..32]);
    second[48..56].copy_from_slice(&first[48..56]);
    scene.ingest(&first);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let claims = scene.adapter.claims.clone();
    let count = scene.adapter.claim_counts;
    let bootstrap = scene.bootstrap(proof, 0);
    let outcome = scene.seal(&bootstrap);
    assert_eq!(
        scene.adapter.claims, claims,
        "ambiguous conversion must consume no invocation's claim"
    );
    assert_eq!(scene.adapter.claim_counts, count);
    assert_eq!(
        outcome
            .expect_err("identical physical tuple needs explicit correlation refusal")
            .gap,
        JournalGap::ImageTainted
    );
    assert!(scene.model.project().objects.is_empty());
    let retry = scene
        .seal(&bootstrap)
        .expect_err("ambiguity remains unresolved");
    assert_eq!(retry.gap, JournalGap::ImageTainted);
    assert_eq!(scene.adapter.claims, claims);
}

#[test]
fn object_journal_c2_consumed_identity_stays_stale_after_1025_calls() {
    let mut scene = Scene::new(image_default());
    let function = function_id("C_SignUpdate");
    let begin = begin_bytes(1, 1, function, 0);
    let end = end_bytes_absent(&begin, 0, ENTRY_NS + 50);
    let JournalRecord::End(native) = decode_journal_record(&end, &scene.descriptors).unwrap()
    else {
        panic!("END")
    };
    let first = scene
        .fixture
        .admit_original_event("C_SignUpdate", native.payload_base().event);
    let proof = scene.adapter.attest_key(&first).unwrap();
    scene.ingest(&begin);
    scene.ingest(&end);
    let bootstrap = scene.bootstrap(proof, 0);
    let delayed = scene.seal(&bootstrap).unwrap();
    assert_eq!(
        delayed.prefix.settled()[0].key.admission(),
        first.h0_ordinal()
    );
    assert_eq!(
        scene.adapter.attest_key(&first),
        Err(AttestationRefusal::InvocationStale)
    );
    for sequence in 2..=1_026 {
        scene.attest_function("C_SignUpdate");
        let begin = begin_bytes(1, sequence, function, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes_absent(&begin, 0, ENTRY_NS + 50));
        scene.seal(&bootstrap).unwrap();
    }
    assert_eq!(
        scene.adapter.attest_key(&first),
        Err(AttestationRefusal::InvocationStale)
    );
    assert_eq!(scene.adapter.claim_counts, 0);
    assert_eq!(scene.adapter.physical_return_floors.len(), 1);
    assert_eq!(
        delayed.prefix.settled()[0].key.admission(),
        first.h0_ordinal(),
        "late seal retains its actual original H0 identity"
    );
}

#[test]
fn object_journal_c2_new_native_ticket_cannot_recycle_old_physical_entry() {
    for new_ticket in [false, true] {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest_function("C_SignUpdate");
        let function = function_id("C_SignUpdate");
        let first = begin_bytes(1, 1, function, 0);
        scene.ingest(&first);
        scene.ingest(&end_bytes_absent(&first, 0, ENTRY_NS + 50));
        scene.seal(&scene.bootstrap(proof, 0)).unwrap();
        let floor = scene.adapter.physical_return_floors[&invocation_pid(1)];
        scene.adapter.void_staged(); // Bounded direct-guard reset test.
        let mut replay = begin_bytes_image(
            if new_ticket { 2 } else { 1 },
            if new_ticket { 1 } else { 2 },
            function,
            0,
            (COOKIE, EXEC + 1),
        );
        replay[24..32].copy_from_slice(&first[24..32]);
        replay[48..56].copy_from_slice(&first[48..56]);
        assert_eq!(
            scene.ingest(&replay),
            JournalDisposition::Contradiction(JournalContradiction::SequenceRegression)
        );
        assert_eq!(
            scene.adapter.physical_return_floors[&invocation_pid(1)],
            floor,
            "void/exec/native ticket never reset the physical fence"
        );
        assert_eq!(scene.adapter.claim_counts, 0);
    }
}

#[test]
fn object_journal_c2_namespace_capacity_spares_tracked_namespace() {
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            thread_floors: 1,
            ..JournalLimits::policy()
        },
    );
    let proof = scene.attest_function("C_SignUpdate");
    let function = function_id("C_SignUpdate");
    let first = begin_bytes(1, 1, function, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes_absent(&first, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).unwrap();
    let mut refused = begin_bytes_image(1, 2, function, 0, (COOKIE + 1, EXEC));
    put_u64(&mut refused, 24, invocation_pid(2));
    assert_eq!(
        scene.ingest(&refused),
        JournalDisposition::Contradiction(JournalContradiction::FloorExhausted)
    );
    assert_eq!(
        scene.adapter.claim_counts, 0,
        "capacity burns no unrelated claim"
    );
    scene.attest_function("C_SignUpdate");
    let healthy = begin_bytes(1, 2, function, 0);
    scene.ingest(&healthy);
    scene.ingest(&end_bytes_absent(&healthy, 0, ENTRY_NS + 50));
    assert_eq!(scene.seal(&bootstrap).unwrap().prefix.settled().len(), 1);
    assert_eq!(scene.adapter.physical_return_floors.len(), 1);
}

#[test]
fn object_journal_c2_unique_unconsumed_start_exception_is_bounded_guard_only() {
    let mut scene = Scene::new(image_default());
    let begin = begin_bytes(1, 1, function_id("C_SignUpdate"), 0);
    let JournalRecord::Begin(native) = decode_journal_record(&begin, &scene.descriptors).unwrap()
    else {
        panic!("BEGIN")
    };
    scene.ingest(&begin);
    // Deliberately inject only the later fence for this guard-unit
    // test: normal full-image attribution currently holds unclaimed
    // outer STARTs, so this is not end-to-end ingress evidence.
    scene
        .adapter
        .physical_return_floors
        .insert(native.pid_tgid(), native.entry_ns() + 10_000);
    let event = original_for_validated_begin(&native);
    let admitted = scene.fixture.admit_original_event("C_SignUpdate", event);
    scene
        .adapter
        .attest_key(&admitted)
        .expect("unique retained unconsumed START owns its delayed original return");
    let mut foreign = event;
    foreign.ts_ns -= 1;
    let wrong = scene.fixture.admit_original_event("C_SignUpdate", foreign);
    assert_eq!(
        scene.adapter.attest_key(&wrong),
        Err(AttestationRefusal::InvocationStale)
    );
    assert_eq!(scene.adapter.claim_counts, 1);
}

#[test]
fn object_journal_c2_equal_next_entry_and_previous_return_is_healthy() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_SignUpdate");
    let function = function_id("C_SignUpdate");
    let first = begin_bytes(1, 1, function, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes_absent(&first, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).unwrap();
    let previous_return = scene.adapter.physical_return_floors[&invocation_pid(1)];
    scene.attest_function("C_SignUpdate");
    let mut next = begin_bytes(1, 2, function, 0);
    put_u64(&mut next, 48, previous_return);
    assert_eq!(scene.ingest(&next), JournalDisposition::BeginAdmitted);
    scene.ingest(&end_bytes_absent(&next, 0, ENTRY_NS + 50));
    assert_eq!(scene.seal(&bootstrap).unwrap().prefix.settled().len(), 1);
    assert_eq!(
        scene.adapter.physical_return_floors[&invocation_pid(1)],
        previous_return + 50
    );
}

#[test]
fn object_journal_c2_foreign_begin_identity_never_burns_original_claim() {
    for changed in 0..4 {
        let mut scene = Scene::new(image_default());
        let function = function_id("C_SignUpdate");
        let begin = begin_bytes(1, 1, function, 0);
        let end = end_bytes_absent(&begin, 0, ENTRY_NS + 50);
        let JournalRecord::End(native) = decode_journal_record(&end, &scene.descriptors).unwrap()
        else {
            panic!("END")
        };
        let admitted = scene
            .fixture
            .admit_original_event("C_SignUpdate", native.payload_base().event);
        let proof = scene.adapter.attest_key(&admitted).unwrap();
        let mut foreign = begin;
        match changed {
            0 => put_u64(&mut foreign, 24, invocation_pid(2)),
            1 => put_u64(&mut foreign, 48, invocation_entry_ns(1, 1) + 1),
            2 => put_u32(&mut foreign, 104, fixture_slot(function).unwrap() + 1),
            _ => put_u64(&mut foreign, 32, COOKIE + 1),
        }
        scene.ingest(&foreign);
        scene.ingest(&end_bytes_absent(&foreign, 0, ENTRY_NS + 50));
        let claims = scene.adapter.claims.clone();
        scene
            .seal(&scene.bootstrap(proof, 0))
            .expect_err("different physical identity is not the admitted original");
        assert_eq!(scene.adapter.claims, claims);
        assert_eq!(scene.adapter.claim_counts, 1);
    }
}

#[test]
fn object_journal_c2_adapter_refuses_independent_drain_namespace() {
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    scene.adapter.attest_key(&admitted).unwrap();
    let grant = SessionDrainGrant::observe(&scene.producers(), &admitted).unwrap();
    scene.adapter.bind_session_drain(&grant).unwrap();
    let mut other = Scene::new(image_default());
    other.retained_events = crate::events::EventsDomain::test_standin(8);
    let foreign = other.fixture.admit();
    scene.adapter.attest_key(&foreign).unwrap();
    let grant = SessionDrainGrant::observe(&other.producers(), &foreign).unwrap();
    assert_eq!(
        scene.adapter.bind_session_drain(&grant),
        Err(DrainBindRefusal::DrainConflict)
    );
    let same_cursor = crate::attach::SessionDrainProducers::test_pair(
        other.fixture.domain(),
        scene.retained_events.clone(),
    );
    let grant = SessionDrainGrant::observe(&same_cursor, &foreign).unwrap();
    scene
        .adapter
        .bind_session_drain(&grant)
        .expect("native domains can share the same retained Session cursor");
}

/// Direct era/request guard: production currently has no era-revival
/// path, so this deliberately scripts the mismatched request only.
#[test]
fn object_journal_c2_failure_scope_preserves_full_era() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, function_id("C_CreateObject"), 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let receipt = scene.bootstrap(proof, 0);
    let next_era = BootstrapReceipt::scripted(
        JournalDomainProof {
            era: proof.era + 1,
            ..proof
        },
        BirthKind::ExecMarker,
        0,
        scene.closure_generation(),
    );
    let old_failure = scene.adapter.scripted_failure(
        JournalGap::ClosureStale,
        &receipt,
        ObjectEffects::default(),
    );
    assert!(old_failure.affects_domain(receipt.domain()));
    assert!(!old_failure.affects_domain(next_era.domain()));
    let audit = scene.audit();
    let frontier = scene.adapter.consumed_frontier();
    let failure = scene
        .seal_explicit(
            &audit,
            &next_era,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&next_era),
        )
        .expect_err("unknown requested era is inert");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    assert!(!failure.affects_domain(receipt.domain()));
    assert!(!failure.affects_domain(next_era.domain()));
    assert!(
        old_failure.affects_domain(receipt.domain()),
        "scope is an immutable snapshot"
    );
    scene
        .seal(&receipt)
        .expect("the actual current era remains healthy");
    let global = scene.adapter.global_failure(JournalGap::Stopped);
    let SealFailureScope::AffectedDomains(domains) = global.scope else {
        panic!("global snapshot")
    };
    assert_eq!(domains.len(), 1);
    assert_eq!(std::mem::size_of::<ObjectDomain>(), 40);
    assert!(domains.capacity() <= scene.adapter.limits.domain_keys);
    eprintln!(
        "C2 scoped-loss storage: {} domains, {} requested bytes; maximum {} bytes",
        domains.len(),
        domains.capacity() * std::mem::size_of::<ObjectDomain>(),
        JournalLimits::policy().domain_keys * std::mem::size_of::<ObjectDomain>()
    );
}

#[test]
fn object_journal_c2_same_shape_reversed_returns_keep_actual_h0_identity() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS;
    let mut scene = Scene::new(image_default());
    let function = function_id("C_SignInit");
    let capture = capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL;
    let first = begin_bytes_shaped(
        1,
        1,
        function,
        0,
        (COOKIE, EXEC),
        SESSION,
        1,
        capture,
        Some((7, 1)),
        None,
        FLAGS,
    );
    let mut second = begin_bytes_shaped(
        2,
        1,
        function,
        0,
        (COOKIE, EXEC),
        SESSION,
        1,
        capture,
        Some((7, 1)),
        None,
        FLAGS,
    );
    put_u64(&mut second, 48, invocation_entry_ns(1, 1) + 10);
    let first_end = end_bytes(&first, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 60);
    let second_end = end_bytes(&second, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 20);
    // H0 admits in physical return order, opposite native BEGIN order.
    let JournalRecord::End(second_return) =
        decode_journal_record(&second_end, &scene.descriptors).unwrap()
    else {
        panic!("END")
    };
    let admitted_second = scene
        .fixture
        .admit_original_event("C_SignInit", second_return.payload_base().event);
    let proof = scene.adapter.attest_key(&admitted_second).unwrap();
    let JournalRecord::End(first_return) =
        decode_journal_record(&first_end, &scene.descriptors).unwrap()
    else {
        panic!("END")
    };
    let admitted_first = scene
        .fixture
        .admit_original_event("C_SignInit", first_return.payload_base().event);
    scene.adapter.attest_key(&admitted_first).unwrap();
    scene.ingest(&first);
    scene.ingest(&second);
    scene.ingest(&second_end);
    scene.ingest(&first_end);
    let seal = scene
        .seal(&scene.bootstrap(proof, 0))
        .expect("distinct physical identities need no rank inference");
    assert_eq!(seal.prefix.settled().len(), 2);
    assert_eq!(
        seal.prefix.settled()[0].key.admission(),
        admitted_first.h0_ordinal()
    );
    assert_eq!(
        seal.prefix.settled()[1].key.admission(),
        admitted_second.h0_ordinal()
    );
    let mut s1 = crate::semantics_edge::EdgeSemantics::default();
    s1.observe(admitted_second.s1_facts());
    s1.observe(admitted_first.s1_facts());
    assert_eq!(
        (s1.calls(), s1.started(), s1.cancelled(), s1.unknown()),
        (2, 2, 1, 0)
    );
    assert_eq!(
        s1.completed(),
        0,
        "identity binding invents no S1 completion"
    );
}

/// The safe-entry producer reads the mechanism word only at return,
/// so the staged BEGIN carries NONE + sentinel while the H0 admission
/// (and the END) carry VALUE + word. Claims are keyed by the
/// entry-invariant identity and checked against the BEGIN through the
/// producer's rewrite rules, so the claim names its own BEGIN and the
/// seal certifies. Exact fingerprint equality left this shape
/// Unclaimed and held the seal on `BoundNotReady` (the live wedge of
/// the first linked `--system --key-operations` seal).
#[test]
fn object_journal_return_read_mechanism_claim_seals() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS;
    use p11scope_ebpf_common::{MECH_NONE, capture};
    let mut scene = Scene::new(image_default());
    let function = function_id("C_SignInit");
    let begin = begin_bytes_shaped(
        1,
        1,
        function,
        0,
        (COOKIE, EXEC),
        SESSION,
        MECH_NONE,
        capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL,
        Some((7, 1)),
        None,
        FLAGS,
    );
    scene.ingest(&begin);
    let mut end = end_bytes(&begin, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 60);
    // The return probe's rewrite: VALUE + word over the entry's NONE
    // + sentinel, at the END event's mechanism/capture offsets.
    put_u64(&mut end, 24 + 48, 1);
    put_u32(
        &mut end,
        24 + 280,
        capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
    );
    assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    let JournalRecord::End(staged) = decode_journal_record(&end, &scene.descriptors).unwrap()
    else {
        panic!("END")
    };
    let returned = staged.payload_base().event;
    assert_eq!(returned.mechanism, 1);
    assert_eq!(
        returned.capture & capture::MECHANISM_MASK,
        capture::MECHANISM_VALUE,
        "the twin models the return rewrite, not equality-by-copy"
    );
    let admitted = scene.fixture.admit_original_event("C_SignInit", returned);
    let JournalRecord::Begin(native) = decode_journal_record(&begin, &scene.descriptors).unwrap()
    else {
        panic!("BEGIN")
    };
    let admitted_fp = admitted
        .journal_call_fingerprint()
        .expect("the paired return files a claim");
    assert_ne!(
        (native.entry_mechanism(), native.capture()),
        (admitted_fp.mechanism, admitted_fp.capture),
        "entry-side vs return-side words diverge"
    );
    assert_eq!(
        admitted_fp.identity(),
        identity_of_begin(&native),
        "the entry-invariant identity agrees"
    );
    let proof = scene
        .adapter
        .attest_key(&admitted)
        .expect("paired return attests");
    let sealed = scene.seal(&scene.bootstrap(proof, 0));
    assert!(
        sealed.is_ok(),
        "the return-read claim names its BEGIN: {:?}",
        sealed.err().map(|failure| failure.gap)
    );
}

/// One production-shaped enriched call: the BEGIN keeps the safe
/// entry's words, the END carries the return rewrites of the real
/// shared return constructor, and the H0 admission is the END's own
/// return event (`forge` lets a twin admit a different return).
/// Returns the scene after ingest and attestation, plus the proof.
fn enriched_claim_scene(
    name: &str,
    rewrite: impl FnOnce(
        &mut p11scope_ebpf_common::CallStart,
        &mut p11scope_ebpf_common::object_flow::ReturnEventFacts,
    ),
    forge: impl FnOnce(&mut Event),
) -> (Scene, JournalDomainProof) {
    let (begin, end) = producer_agreement_pair(name, rewrite);
    let mut scene = Scene::new(image_default());
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    let JournalRecord::End(staged) = decode_journal_record(&end, &scene.descriptors).unwrap()
    else {
        panic!("END")
    };
    let mut returned = staged.payload_base().event;
    forge(&mut returned);
    let admitted = scene.fixture.admit_original_event(name, returned);
    let proof = scene
        .adapter
        .attest_key(&admitted)
        .expect("the paired return attests");
    (scene, proof)
}

/// Every return rewrite the producer makes keeps the admission claim
/// on its own staged BEGIN: absent session to `SESSION_NONE`
/// (`C_Initialize`, `C_Finalize`, `C_CloseAllSessions`: the BPF entry
/// sets `SESSION_NONE` for a call with no session argument while the
/// journal BEGIN keeps word 0), the returned `C_OpenSession` handle
/// (read only at return), and the
/// mechanism read at return (VALUE, including the value 0 of
/// `CKM_RSA_PKCS_KEY_PAIR_GEN`, or UNREADABLE with the read failure).
/// The seal certifies each one.
#[test]
fn object_journal_return_enriched_claims_seal() {
    use p11scope_ebpf_common::{MECH_NONE, SESSION_NONE};
    type Rewrite = fn(
        &mut p11scope_ebpf_common::CallStart,
        &mut p11scope_ebpf_common::object_flow::ReturnEventFacts,
    );
    let cases: [(&str, &str, Rewrite); 7] = [
        ("C_Initialize", "absent-session", |_, _| {}),
        ("C_Finalize", "absent-session", |_, _| {}),
        ("C_CloseAllSessions", "absent-session", |_, _| {}),
        ("C_OpenSession", "returned-handle", |_, _| {}),
        ("C_SignInit", "mechanism-value", |_, _| {}),
        ("C_SignInit", "mechanism-value-zero", |_, facts| {
            facts.mechanism = 0;
        }),
        ("C_SignInit", "mechanism-unreadable", |_, facts| {
            facts.mechanism = MECH_NONE;
            facts.capture_flags = (facts.capture_flags & !capture::MECHANISM_MASK)
                | capture::MECHANISM_UNREADABLE
                | capture::ARG_READ_FAILURE;
        }),
    ];
    for (name, shape, rewrite) in cases {
        let (mut scene, proof) = enriched_claim_scene(name, rewrite, |_| {});
        let begin = scene
            .adapter
            .open
            .values()
            .next()
            .expect("staged BEGIN")
            .begin;
        let returned = scene.adapter.open.values().next().unwrap().end.unwrap();
        let returned = returned.end.payload_base().event;
        assert!(
            (
                begin.session_word(),
                begin.entry_mechanism(),
                begin.capture()
            ) != (returned.session, returned.mechanism, returned.capture),
            "{shape}: the twin models a return rewrite, not equality-by-copy"
        );
        if shape == "absent-session" {
            assert_eq!((begin.session_word(), returned.session), (0, SESSION_NONE));
        }
        let bootstrap = scene.bootstrap(proof, 0);
        let sealed = scene.seal(&bootstrap);
        assert!(
            sealed.is_ok(),
            "{name} {shape}: the claim names its own BEGIN: {:?}",
            sealed.err().map(|failure| failure.gap)
        );
    }
}

/// Lost END: the preserved ordinary CALL carries the return-enriched
/// mechanism while the BEGIN keeps the entry's `MECH_NONE`. The CALL
/// still corroborates its own BEGIN, the claim (filed from that same
/// return) names it, and the bounded loss seals.
#[test]
fn object_journal_return_enriched_lost_end_corroborates_and_seals() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
    let (begin, end) = producer_agreement_pair("C_SignInit", |_, _| {});
    let mut scene = Scene::new(image_default());
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let JournalRecord::End(lost) = decode_journal_record(&end, &scene.descriptors).unwrap() else {
        panic!("END")
    };
    let call = lost.payload_base().event;
    assert_eq!(
        call.capture & capture::MECHANISM_MASK,
        capture::MECHANISM_VALUE,
        "the preserved CALL carries the return-read mechanism"
    );
    assert_eq!(
        scene.ingest_ordinary(call),
        JournalDisposition::ReturnObserved,
        "the enriched CALL corroborates its own BEGIN"
    );
    assert_eq!(
        scene.ingest(&abandon_bytes(
            1,
            1,
            JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
            (COOKIE, EXEC)
        )),
        JournalDisposition::AbandonStaged
    );
    let admitted = scene.fixture.admit_original_event("C_SignInit", call);
    let proof = scene
        .adapter
        .attest_key(&admitted)
        .expect("the preserved return attests");
    let bootstrap = scene.bootstrap(proof, 0);
    let sealed = scene.seal(&bootstrap);
    assert!(
        sealed.is_ok(),
        "the lost-END claim names its BEGIN: {:?}",
        sealed.err().map(|failure| failure.gap)
    );
}

/// A later collected ordinal that is not this key's history: an
/// ordinary CALL of another image. It only advances the frontier.
fn foreign_pad(scene: &mut Scene) {
    let mut pad = ordinary_for(&begin_bytes(1, 9, function_id("C_CreateObject"), 0), 0);
    pad.image.task_cookie ^= 0x5a5a;
    assert_eq!(
        scene.ingest_ordinary(pad),
        JournalDisposition::OrdinaryCounted
    );
}

/// One sealed `C_Finalize` with return value `rv`, then a later seal
/// of the same key at an advanced frontier with nothing new for it.
fn finalize_then_later_seal(
    rv: u64,
) -> (Scene, BootstrapReceipt, Result<SealSuccess, SealFailure>) {
    let (mut scene, proof) = enriched_claim_scene(
        "C_Finalize",
        |_, facts| {
            facts.rv = rv;
        },
        |_| {},
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let first = scene
        .seal(&bootstrap)
        .expect("the C_Finalize seal certifies");
    assert_eq!(
        first.prefix.settled().len(),
        1,
        "the first seal settles C_Finalize"
    );
    foreign_pad(&mut scene);
    let later = scene.seal(&bootstrap);
    (scene, bootstrap, later)
}

/// A sealed successful `C_Finalize` completes its era: a later seal
/// (any later H0 activity in `--system`) succeeds with nothing new,
/// never `DomainEnded`, and the model counts no ended-domain gap.
#[test]
fn object_journal_sealed_finalize_completes_era() {
    let (mut scene, bootstrap, later) = finalize_then_later_seal(0);
    let later = later.unwrap_or_else(|failure| {
        panic!("a completed era seals with nothing new: {:?}", failure.gap)
    });
    assert!(later.prefix.settled().is_empty(), "nothing new is settled");
    assert!(
        !later.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: ObjectGap::DomainEnded
            }
        )),
        "no ended-domain effect"
    );
    assert_eq!(scene.model.project().gap(ObjectGap::DomainEnded), 0);
    // Repeated later seals stay complete.
    foreign_pad(&mut scene);
    let again = scene.seal(&bootstrap);
    assert!(
        again
            .as_ref()
            .is_ok_and(|seal| seal.prefix.settled().is_empty()),
        "the completed era stays complete: {:?}",
        again.err().map(|failure| failure.gap)
    );
    assert_eq!(scene.model.project().gap(ObjectGap::DomainEnded), 0);
}

/// Twin: a `C_Finalize` whose outcome is ambiguous (GENERAL_ERROR)
/// still ends the model domain, but it proves no completion: the later
/// seal keeps today's `DomainEnded` refusal.
#[test]
fn object_journal_ambiguous_finalize_still_ends_era() {
    let (scene, _, later) = finalize_then_later_seal(pkcs11_types::CkRv::GENERAL_ERROR.0);
    let failure = later.expect_err("an ambiguous Finalize is no completed history");
    assert_eq!(failure.gap, JournalGap::DomainEnded);
    assert_eq!(scene.model.project().gap(ObjectGap::DomainEnded), 1);
}

/// Twin: a failed `C_Finalize` (an ordinary error) ends nothing; the
/// key stays live and a later seal is an ordinary empty success.
#[test]
fn object_journal_failed_finalize_keeps_era_live() {
    let (_, _, later) = finalize_then_later_seal(pkcs11_types::CkRv::ARGUMENTS_BAD.0);
    let later = later.unwrap_or_else(|failure| panic!("live era: {:?}", failure.gap));
    assert!(later.prefix.settled().is_empty());
}

/// Twin: new history for the finalized key after its completed era
/// (the client calls again) cannot be proved under the ended domain;
/// the seal keeps today's refusal (the ended model refuses the new
/// call's conversion) instead of succeeding with nothing new.
#[test]
fn object_journal_sealed_finalize_with_new_history_still_ends_era() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let (mut scene, proof) = enriched_claim_scene("C_Finalize", |_, _| {}, |_| {});
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("the C_Finalize seal certifies");
    scene.attest();
    let create = begin_bytes(1, 2, function_id("C_CreateObject"), 0);
    assert_eq!(scene.ingest(&create), JournalDisposition::BeginAdmitted);
    assert_eq!(
        scene.ingest(&end_bytes(&create, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50)),
        JournalDisposition::EndStaged
    );
    let failure = scene
        .seal(&bootstrap)
        .expect_err("new history after a completed era is not nothing new");
    assert_eq!(failure.gap, JournalGap::ModelRefused);
    assert_eq!(
        crate::semantics_key_use::disposition_of(failure.gap),
        crate::semantics_key_use::SealFailureDisposition::Fallback
    );
}

/// A claim on the entry's own entry-time identity that reports a
/// return this call cannot have made can never be corrected (the
/// identity is one invocation): the seal ends with a named,
/// non-retry gap and the image is tainted, never an unbounded
/// `BoundNotReady` hold. Each enriched word is covered, BEGIN-only
/// (rewrite rules) and with the END staged (exact match).
#[test]
fn object_journal_contradicting_claim_ends_seal_named() {
    use crate::semantics_key_use::{SealFailureDisposition, disposition_of};
    type Forge = fn(&mut Event);
    let cases: [(&str, &str, Forge); 6] = [
        ("C_Initialize", "session", |event| event.session = 5),
        ("C_Finalize", "session", |event| event.session = 0x9090),
        ("C_CloseAllSessions", "session", |event| event.session = 1),
        ("C_OpenSession", "rv", |event| event.rv = 5),
        ("C_SignInit", "session", |event| event.session ^= 1),
        ("C_SignInit", "capture", |event| {
            event.capture ^= capture::OUTPUT_NULL
        }),
    ];
    let mut wrong = Vec::new();
    for (name, field, forge) in cases {
        for staged_end in [false, true] {
            let (mut scene, proof) = if staged_end {
                enriched_claim_scene(name, |_, _| {}, forge)
            } else {
                begin_only_claim_scene(name, |_, _| {}, forge)
            };
            let image = (scene.fixture.image.task_cookie, scene.fixture.image.exec_id);
            let bootstrap = scene.bootstrap(proof, 0);
            let gap = scene.seal(&bootstrap).map(|_| ()).map_err(|f| f.gap);
            if gap != Err(JournalGap::ClaimUnmatched)
                || disposition_of(JournalGap::ClaimUnmatched) != SealFailureDisposition::Fallback
                || !scene.adapter.is_tainted(image)
            {
                wrong.push(format!("{name} {field} end={staged_end}: {gap:?}"));
            }
            // No retry loop: the next seal also refuses without holding.
            let again = scene.seal(&bootstrap).map(|_| ()).map_err(|f| f.gap);
            if again.is_ok() || again == Err(JournalGap::BoundNotReady) {
                wrong.push(format!("{name} {field} end={staged_end} again: {again:?}"));
            }
        }
        // Healthy twin: the producer's own return names its BEGIN.
        let (mut scene, proof) = enriched_claim_scene(name, |_, _| {}, |_| {});
        let bootstrap = scene.bootstrap(proof, 0);
        if let Err(failure) = scene.seal(&bootstrap) {
            wrong.push(format!("{name} healthy: {:?}", failure.gap));
        }
    }
    assert!(wrong.is_empty(), "contradictions end named: {wrong:#?}");
}

/// An unclaimed staged call whose END's H0 position the audit shows
/// disposed (clean H3 coverage below the allocation watermark) can
/// never be claimed later: the seal ends named. Twins: the same call
/// while its position is still pending, uncovered or without a
/// collected origin keeps waiting (`BoundNotReady`).
#[test]
fn object_journal_unclaimed_entry_past_audit_bound_ends_named() {
    use super::joint_driver::CollectedCallOrigin;
    // (origin position, h0_below, pending floor, expected)
    let cases: [(Option<u64>, u64, Option<u64>, JournalGap); 5] = [
        (Some(3), 20, None, JournalGap::ClaimUnmatched),
        (Some(3), 3, None, JournalGap::BoundNotReady),
        // An admission still pending at its position holds in H3.
        (Some(3), 20, Some(3), JournalGap::H3Pending),
        (Some(30), 20, None, JournalGap::BoundNotReady),
        (None, 20, None, JournalGap::BoundNotReady),
    ];
    let mut wrong = Vec::new();
    for (origin, h0_below, pending_floor, expected) in cases {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let (begin, end) = producer_agreement_pair("C_SignInit", |_, _| {});
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
        let staged = *scene.adapter.open.keys().next().expect("staged");
        scene
            .adapter
            .open
            .get_mut(&staged)
            .expect("staged")
            .collected_origin = origin.map(CollectedCallOrigin::scripted);
        let staged_max = scene.fixture.next_token.max(h0_below.saturating_sub(1));
        let audit = JournalAuditReceipt::scripted_h0(
            7,
            7,
            None,
            0,
            H3DispositionEvidence::scripted_clean_pending(staged_max, pending_floor),
            scene.closure_generation(),
            h0_below,
        );
        let bootstrap = scene.bootstrap(proof, 0);
        let frontier = scene.adapter.consumed_frontier();
        let fresh = SessionBirthEvidence::scripted_for_receipt(&bootstrap);
        let gap = scene
            .seal_explicit(&audit, &bootstrap, frontier, fresh)
            .map(|_| ())
            .map_err(|failure| failure.gap);
        if gap != Err(expected) {
            wrong.push(format!(
                "origin {origin:?} below {h0_below} floor {pending_floor:?}: {gap:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "past-audit unclaimed entries: {wrong:#?}");
}

/// The END of a successful `C_OpenSession` carries the returned
/// handle (read at return under allowlist v1, validated by the
/// BEGIN/END agreement), so the sealed open mints an opened session
/// with no `output_unreadable` gap. Twins: a failed open and an OK
/// whose return read failed (`SESSION_NONE`) mint nothing; the
/// unreadable one keeps its honest gap.
#[test]
fn object_journal_open_session_seals_its_returned_handle() {
    use crate::semantics_objects::SessionOrigin;
    use p11scope_ebpf_common::SESSION_NONE;
    type Rewrite = fn(
        &mut p11scope_ebpf_common::CallStart,
        &mut p11scope_ebpf_common::object_flow::ReturnEventFacts,
    );
    // (case, rewrite, opened sessions, output_unreadable gaps)
    let cases: [(&str, Rewrite, usize, u64); 3] = [
        ("returned-handle", |_, _| {}, 1, 0),
        (
            "failed-rv",
            |_, facts| {
                facts.rv = 5;
                facts.session = SESSION_NONE;
            },
            0,
            0,
        ),
        (
            "return-unreadable-word",
            |_, facts| facts.session = SESSION_NONE,
            0,
            1,
        ),
    ];
    let mut wrong = Vec::new();
    for (case, rewrite, opened, unreadable) in cases {
        let (mut scene, proof) = enriched_claim_scene("C_OpenSession", rewrite, |_| {});
        let bootstrap = scene.bootstrap(proof, 0);
        if let Err(failure) = scene.seal(&bootstrap) {
            wrong.push(format!("{case}: seal {:?}", failure.gap));
            continue;
        }
        let projection = scene.model.project();
        let seen = projection
            .sessions
            .iter()
            .filter(|view| view.origin == SessionOrigin::Opened)
            .count();
        let gaps = projection.gap(ObjectGap::OutputUnreadable);
        if (seen, gaps) != (opened, unreadable) {
            wrong.push(format!("{case}: opened {seen} output_unreadable {gaps}"));
        }
    }
    assert!(wrong.is_empty(), "OpenSession outputs: {wrong:#?}");
}

/// Attribution of the scene's one staged entry under `proof`'s key.
fn staged_attribution(scene: &Scene, proof: JournalDomainProof) -> CallAttribution {
    let entry = scene.adapter.open.values().next().expect("staged BEGIN");
    let live = scene.adapter.live_keys_for_image(entry.image);
    scene
        .adapter
        .attribute_call(proof.key, &shape_of_entry(entry), &live)
}

/// A production BEGIN (no END yet) and one H0 admission whose return
/// `forge` may change: isolates the BEGIN-side rewrite rules.
fn begin_only_claim_scene(
    name: &str,
    rewrite: impl FnOnce(
        &mut p11scope_ebpf_common::CallStart,
        &mut p11scope_ebpf_common::object_flow::ReturnEventFacts,
    ),
    forge: impl FnOnce(&mut Event),
) -> (Scene, JournalDomainProof) {
    let (begin, end) = producer_agreement_pair(name, rewrite);
    let mut scene = Scene::new(image_default());
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let JournalRecord::End(staged) = decode_journal_record(&end, &scene.descriptors).unwrap()
    else {
        panic!("END")
    };
    let mut returned = staged.payload_base().event;
    forge(&mut returned);
    let admitted = scene.fixture.admit_original_event(name, returned);
    let proof = scene
        .adapter
        .attest_key(&admitted)
        .expect("the forged return still attests a key");
    (scene, proof)
}

/// Each enriched word has a healthy twin (the producer's own return
/// names the BEGIN: Mine) and mismatch twins (a return the producer
/// could not have made from this BEGIN: Unclaimed, and the seal holds
/// rather than converting another call's claim).
#[test]
fn object_journal_enriched_claim_mismatch_stays_unclaimed() {
    use p11scope_ebpf_common::SESSION_NONE;
    type Rewrite = fn(
        &mut p11scope_ebpf_common::CallStart,
        &mut p11scope_ebpf_common::object_flow::ReturnEventFacts,
    );
    type Forge = fn(&mut Event);
    let cases: [(&str, &str, Rewrite, Forge); 12] = [
        // Absent session: only SESSION_NONE (or OpenSession's handle).
        (
            "C_Initialize",
            "session-not-none",
            |_, _| {},
            |event| {
                event.session = 5;
            },
        ),
        (
            "C_Finalize",
            "session-not-none",
            |_, _| {},
            |event| {
                event.session = 0x9090;
            },
        ),
        (
            "C_CloseAllSessions",
            "session-handle",
            |_, _| {},
            |event| {
                event.session = 1;
            },
        ),
        // OpenSession's output needs an OK (or 0x204) return.
        (
            "C_OpenSession",
            "handle-on-failure",
            |_, _| {},
            |event| {
                event.rv = 5;
            },
        ),
        // A non-sessionless call keeps its session exact.
        (
            "C_SignInit",
            "session-changed",
            |_, _| {},
            |event| {
                event.session ^= 1;
            },
        ),
        // Mechanism read at return needs a mechanism-allowing rv.
        (
            "C_SignInit",
            "mechanism-on-failure",
            |_, _| {},
            |event| {
                event.rv = 5;
            },
        ),
        // Only mechanism-state and read-failure bits may change.
        (
            "C_SignInit",
            "output-bits-changed",
            |_, _| {},
            |event| {
                event.capture ^= capture::OUTPUT_NULL;
            },
        ),
        // A NULL mechanism state is never a return rewrite.
        (
            "C_SignInit",
            "mechanism-null",
            |_, _| {},
            |event| {
                event.capture =
                    (event.capture & !capture::MECHANISM_MASK) | capture::MECHANISM_NULL;
            },
        ),
        // UNREADABLE at return keeps the sentinel and the failure bit.
        (
            "C_SignInit",
            "unreadable-with-word",
            |_, _| {},
            |event| {
                event.capture = (event.capture & !capture::MECHANISM_MASK)
                    | capture::MECHANISM_UNREADABLE
                    | capture::ARG_READ_FAILURE;
            },
        ),
        // Identity words stay exact: another entry time or flags word
        // is another call.
        (
            "C_SignInit",
            "entry-time",
            |_, _| {},
            |event| {
                event.duration_ns += 1;
            },
        ),
        (
            "C_OpenSession",
            "flags",
            |_, _| {},
            |event| {
                event.flags ^= 1;
            },
        ),
        (
            "C_Initialize",
            "user-type",
            |_, _| {},
            |event| {
                event.user_type ^= 1;
            },
        ),
    ];
    // Every case runs; the failures are reported together.
    let mut wrong = Vec::new();
    for (name, shape, rewrite, forge) in cases {
        let (scene, proof) = begin_only_claim_scene(name, rewrite, |_| {});
        let healthy = staged_attribution(&scene, proof);
        let (mut scene, proof) = begin_only_claim_scene(name, rewrite, forge);
        let forged = staged_attribution(&scene, proof);
        // A forged return on the BEGIN's own entry-time identity
        // contradicts it for good: the seal ends named. A forge that
        // moved the identity leaves the BEGIN's own claim still able
        // to arrive: the seal holds.
        let contradicted = {
            let entry = scene.adapter.open.values().next().expect("staged BEGIN");
            scene
                .adapter
                .identity_claimed(&shape_of_entry(entry).identity)
        };
        let expected = if contradicted {
            JournalGap::ClaimUnmatched
        } else {
            JournalGap::BoundNotReady
        };
        let bootstrap = scene.bootstrap(proof, 0);
        let sealed = scene.seal(&bootstrap).map(|_| ()).map_err(|hold| hold.gap);
        if healthy != CallAttribution::Mine
            || forged != CallAttribution::Unclaimed
            || sealed != Err(expected)
        {
            wrong.push(format!("{name} {shape}: {healthy:?} {forged:?} {sealed:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "healthy twins name their BEGIN, forged returns stay Unclaimed and end named or hold: {wrong:#?}"
    );
    // The absent-session healthy twin really is a rewrite.
    let (scene, _) = begin_only_claim_scene("C_Initialize", |_, _| {}, |_| {});
    let entry = scene.adapter.open.values().next().unwrap();
    assert_eq!(entry.begin.session_word(), 0);
    assert_eq!(
        scene
            .adapter
            .claims
            .values()
            .next()
            .unwrap()
            .values()
            .next()
            .unwrap()[0]
            .returned
            .session,
        SESSION_NONE
    );
}

/// H9 binds a sealed call to its staged head by admission, function,
/// session and mechanism class. The sealed class is the BEGIN's
/// entry-time one and the head carries the return-time S1 words, so
/// the binding allows exactly the producer's class-level rewrites and
/// nothing else.
#[test]
fn object_journal_sealed_call_matches_return_enriched_head() {
    for name in [
        "C_Initialize",
        "C_Finalize",
        "C_CloseAllSessions",
        "C_OpenSession",
        "C_SignInit",
    ] {
        let (mut scene, proof) = enriched_claim_scene(name, |_, _| {}, |_| {});
        let returned = scene.adapter.open.values().next().unwrap().end.unwrap();
        let returned = returned.end.payload_base().event;
        let bootstrap = scene.bootstrap(proof, 0);
        let success = scene.seal(&bootstrap).expect("the enriched call seals");
        let call = &success.prefix.settled()[0];
        let function = function_id(name);
        let head = call.key.admission();
        assert!(
            call.matches_head(function, returned.session, returned.capture, head),
            "{name}: the sealed call binds its own return-enriched head"
        );
        assert!(
            !call.matches_head(function, returned.session, returned.capture, head + 1),
            "{name}: another admission never binds"
        );
        if name != "C_OpenSession" {
            assert!(
                !call.matches_head(function, returned.session ^ 1, returned.capture, head),
                "{name}: only SESSION_NONE or the call's own session"
            );
        }
        let null = (returned.capture & !capture::MECHANISM_MASK) | capture::MECHANISM_NULL;
        assert!(
            !call.matches_head(function, returned.session, null, head),
            "{name}: a NULL mechanism is never a return rewrite"
        );
        if name != "C_SignInit" {
            let value = (returned.capture & !capture::MECHANISM_MASK) | capture::MECHANISM_VALUE;
            assert!(
                !call.matches_head(function, returned.session, value, head),
                "{name}: no mechanism argument, no mechanism read at return"
            );
        }
    }
}

/// The END corroborates the claim's full return-time fingerprint
/// exactly: a claim that agrees with the BEGIN's rewrite rules but
/// reports another mechanism word than the staged END is not this
/// call's claim.
#[test]
fn object_journal_enriched_claim_must_match_staged_end_exactly() {
    let (scene, proof) = enriched_claim_scene("C_SignInit", |_, _| {}, |_| {});
    assert_eq!(staged_attribution(&scene, proof), CallAttribution::Mine);
    let (mut scene, proof) = enriched_claim_scene(
        "C_SignInit",
        |_, _| {},
        |event| {
            event.mechanism += 1;
        },
    );
    assert_eq!(
        staged_attribution(&scene, proof),
        CallAttribution::Unclaimed,
        "another returned mechanism than the END"
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let ended = scene
        .seal(&bootstrap)
        .expect_err("the END contradicts the claim");
    // The claim on this entry-time identity can never name it, so
    // the seal ends named rather than waiting for a claim.
    assert_eq!(ended.gap, JournalGap::ClaimUnmatched);
}

/// Two staged BEGINs identical at entry (same thread word, same entry
/// time, every identity word) never share one claim: with one
/// admission neither converts, and with two admissions the claim
/// store taints the image by name.
#[test]
fn object_journal_identical_entry_begins_never_share_a_claim() {
    let (first, first_end) = producer_agreement_pair("C_SignInit", |_, _| {});
    let mut second = first;
    // Another native key (thread 2), same invocation identity.
    put_u64(&mut second, 8, 2);
    for admissions in [1usize, 2] {
        let mut scene = Scene::new(image_default());
        assert_eq!(scene.ingest(&first), JournalDisposition::BeginAdmitted);
        assert_eq!(scene.ingest(&second), JournalDisposition::BeginAdmitted);
        let JournalRecord::End(staged) =
            decode_journal_record(&first_end, &scene.descriptors).unwrap()
        else {
            panic!("END")
        };
        let returned = staged.payload_base().event;
        let mut proof = None;
        for _ in 0..admissions {
            let admitted = scene.fixture.admit_original_event("C_SignInit", returned);
            proof = Some(scene.adapter.attest_key(&admitted).expect("binds"));
        }
        let bootstrap = scene.bootstrap(proof.unwrap(), 0);
        let failure = scene
            .seal(&bootstrap)
            .expect_err("one identity never converts two BEGINs");
        // One admission can name only one of the two: the other can
        // never be claimed (a second claim on one identity taints), so
        // the seal ends named instead of holding BoundNotReady.
        let expected = if admissions == 1 {
            JournalGap::ClaimUnmatched
        } else {
            JournalGap::ImageTainted
        };
        assert_eq!(failure.gap, expected, "{admissions} admissions");
        assert!(
            scene
                .adapter
                .open
                .values()
                .all(|entry| entry.converted_ticket.is_none()),
            "{admissions} admissions: nothing converted"
        );
    }
}

#[test]
fn object_journal_c2_original_interval_refusals_preserve_s1() {
    use crate::semantics_edge::EdgeSemantics;
    let mut scene = Scene::new(image_default());
    let function = function_id("C_SignUpdate");
    let begin = begin_bytes(1, 1, function, 0);
    let JournalRecord::Begin(native) = decode_journal_record(&begin, &scene.descriptors).unwrap()
    else {
        panic!("BEGIN")
    };
    let valid = original_for_validated_begin(&native);
    for invalid in 0..4 {
        let mut event = valid;
        match invalid {
            0 => event.duration_ns = 0,
            1 => {
                event.ts_ns = 10;
                event.duration_ns = 11;
            }
            2 => event.pid_tgid &= 0xffff_ffff_0000_0000,
            _ => event.pid_tgid &= 0xffff_ffff,
        }
        let admitted = scene.fixture.admit_original_event("C_SignUpdate", event);
        assert!(admitted.journal_call_fingerprint().is_none());
        scene.adapter.attest_key(&admitted).unwrap();
        assert_eq!(scene.adapter.claim_counts, 0);
        let mut edge = EdgeSemantics::default();
        edge.observe(admitted.s1_facts());
        assert_eq!(
            edge.calls(),
            1,
            "refusing Joint identity preserves definite S1 input"
        );
    }
}

#[test]
fn object_journal_c2_native_end_interval_mismatch_keeps_claim() {
    let mut scene = Scene::new(image_default());
    let begin = begin_bytes(1, 1, function_id("C_SignUpdate"), 0);
    let end = end_bytes_absent(&begin, 0, ENTRY_NS + 50);
    let JournalRecord::End(native) = decode_journal_record(&end, &scene.descriptors).unwrap()
    else {
        panic!("END")
    };
    let admitted = scene
        .fixture
        .admit_original_event("C_SignUpdate", native.payload_base().event);
    let proof = scene.adapter.attest_key(&admitted).unwrap();
    scene.ingest(&begin);
    scene.ingest(&end_bytes_absent(&begin, 0, ENTRY_NS + 60));
    let claims = scene.adapter.claims.clone();
    let failure = scene
        .seal(&scene.bootstrap(proof, 0))
        .expect_err("a different original END interval is not this admission");
    assert_eq!(failure.gap, JournalGap::H3Pending);
    assert_eq!(scene.adapter.claims, claims);
}

#[test]
fn object_journal_c2_missing_end_pending_physical_return_is_not_completion() {
    let mut scene = Scene::new(image_default());
    let begin = begin_bytes(1, 1, function_id("C_SignInit"), 0);
    let JournalRecord::Begin(native) = decode_journal_record(&begin, &scene.descriptors).unwrap()
    else {
        panic!("BEGIN")
    };
    let mut event = original_for_validated_begin(&native);
    event.rv = pkcs11_types::CkRv::PENDING.0;
    let admitted = scene.fixture.admit_original_event("C_SignInit", event);
    let proof = scene.adapter.attest_key(&admitted).unwrap();
    scene.ingest(&begin);
    let seal = scene
        .seal(&scene.bootstrap(proof, 0))
        .expect("original physical return identifies this open native invocation");
    assert_eq!(seal.prefix.settled().len(), 1);
    assert_eq!(
        seal.prefix.settled()[0].key.admission(),
        admitted.h0_ordinal()
    );
    assert!(seal.prefix.settled()[0].end_cut.is_none());
    assert_eq!(
        scene.adapter.physical_return_floors[&native.pid_tgid()],
        event.ts_ns
    );
    let mut edge = crate::semantics_edge::EdgeSemantics::default();
    edge.observe(admitted.s1_facts());
    assert_eq!(
        edge.completed(),
        0,
        "physical return is never semantic completion"
    );
}

#[test]
fn object_journal_c2_guard_stays_bounded_through_100k_calls() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_SignUpdate");
    let bootstrap = scene.bootstrap(proof, 0);
    let function = function_id("C_SignUpdate");
    for sequence in 1..=100_000 {
        if sequence != 1 {
            scene.attest_function("C_SignUpdate");
        }
        let begin = begin_bytes(1, sequence, function, 0);
        let cut = scene.adapter.consumed_through + 1;
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        scene.ingest(&end_bytes_absent(&begin, 0, ENTRY_NS + 50));
        let seal = scene
            .seal(&bootstrap)
            .expect("healthy namespace never hits a lifetime call cap");
        assert_eq!(seal.prefix.settled().len(), 1);
        assert_eq!(
            seal.prefix.settled()[0].key.admission(),
            scene.paired_admissions[&cut]
        );
        assert_eq!(scene.adapter.floors.len(), 1);
        assert_eq!(scene.adapter.physical_return_floors.len(), 1);
        assert_eq!(scene.adapter.claim_counts, 0);
        assert!(scene.adapter.open.is_empty());
        assert!(scene.adapter.refused.is_empty());
    }
}

#[test]
fn object_journal_c2_retained_outer_survives_inner_return_fence() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_SignUpdate");
    let bootstrap = scene.bootstrap(proof, 0);
    let function = function_id("C_SignUpdate");
    let outer = begin_bytes(1, 1, function, 0);
    scene.ingest(&outer);
    // Original physical API return is admitted even though the
    // native END is delayed. This is algorithm-level late delivery.
    scene
        .seal(&bootstrap)
        .expect("outer START converts from its original return");
    for sequence in 2..=100 {
        scene.attest_function("C_SignUpdate");
        let begin = begin_bytes(1, sequence, function, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes_absent(&begin, 0, ENTRY_NS + 50));
        scene
            .seal(&bootstrap)
            .expect("bounded inner wave advances the physical floor");
    }
    let floor = scene.adapter.physical_return_floors[&invocation_pid(1)];
    assert!(floor > invocation_entry_ns(1, 1) + 100);
    // END retains the exact original physical interval, rather than
    // replacing it with delivery time after the inner calls.
    scene.ingest(&end_bytes_absent(&outer, 0, ENTRY_NS + 100));
    scene
        .seal(&bootstrap)
        .expect("retained outer completes below the advanced floor");
    assert!(scene.adapter.open.is_empty());
    assert_eq!(
        scene.adapter.physical_return_floors[&invocation_pid(1)],
        floor
    );
    assert_eq!(scene.adapter.physical_return_floors.len(), 1);
}

#[test]
fn object_journal_conversion_attributes_per_call_authority() {
    // C4: two provider instances share one image. Each key converts
    // only the calls its own admission authority names; a seal never
    // attributes a sibling instance's calls to whichever key seals
    // first.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    const OTHER_SESSION: u64 = 0x2222_2222_2222_2222;
    let mut scene = Scene::new(image_default());
    let proof_a = scene.attest();
    let mut other = AttestationFixture::new(image_default());
    let proof_b = scene
        .adapter
        .attest_key(&other.admit_session(OTHER_SESSION))
        .expect("second key attests");
    assert_ne!(proof_a, proof_b);
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    let mut second = begin_bytes(2, 1, create, 0);
    put_u64(&mut second, 80, OTHER_SESSION);
    scene.admit_other_end(
        &mut other,
        "C_CreateObject",
        &end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60),
    );
    scene.ingest(&second);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let bootstrap_a = scene.bootstrap(proof_a, 0);
    let sealed_a = scene.seal(&bootstrap_a).expect("first key seals");
    assert_eq!(sealed_a.prefix.settled().len(), 1);
    assert_eq!(sealed_a.prefix.settled()[0].begin_cut, 1);
    let bootstrap_b = scene.bootstrap(proof_b, 0);
    let sealed_b = scene.seal(&bootstrap_b).expect("second key seals its call");
    assert_eq!(sealed_b.prefix.settled().len(), 1);
    assert_eq!(sealed_b.prefix.settled()[0].begin_cut, 2);
}

#[test]
fn object_journal_unknown_staged_entries_barrier_every_domain() {
    // C4: a staged BEGIN for an image no key was attested for is not
    // silently excluded: it barriers every seal past it, and only a
    // void (which drops it explicitly) recovers the domain.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    let strange = begin_bytes_image(2, 1, create, 0, (COOKIE + 9, EXEC));
    scene.ingest(&strange);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let blocked = scene
        .seal(&bootstrap)
        .expect_err("unknown staged entries barrier");
    assert_eq!(blocked.gap, JournalGap::BoundNotReady);
    // A void drops the unknown history explicitly; the domain then
    // resumes above the fence with genuinely new history.
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    let fence = scene.adapter.consumed_through;
    // The void cleared admission claims: re-attest for the new history.
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let resume = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    scene.seal_at(&resume, 8).expect("post-void history seals");
}

#[test]
fn object_journal_unadmitted_shape_barriers_multi_key_seal() {
    // C4: with two live keys on one image, a staged call no admission
    // authority names barriers the seal; it is neither converted nor
    // silently skipped.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    const OTHER_SESSION: u64 = 0x2222_2222_2222_2222;
    const STRAY_SESSION: u64 = 0x3333_3333_3333_3333;
    let mut scene = Scene::new(image_default());
    let proof_a = scene.attest();
    let mut other = AttestationFixture::new(image_default());
    scene
        .adapter
        .attest_key(&other.admit_session(OTHER_SESSION))
        .expect("second key attests");
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    let mut stray = begin_bytes(2, 1, create, 0);
    put_u64(&mut stray, 80, STRAY_SESSION);
    scene.ingest(&stray);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    scene.ingest(&end_bytes(&stray, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let bootstrap_a = scene.bootstrap(proof_a, 0);
    let blocked = scene
        .seal(&bootstrap_a)
        .expect_err("unadmitted shape barriers");
    assert_eq!(blocked.gap, JournalGap::BoundNotReady);
}

#[test]
fn object_journal_late_attestation_after_conversion_refuses() {
    // C4: a second key for an image whose live key already converted
    // refuses attestation: calls converted under sole-key authority
    // cannot be re-examined once a sibling instance appears.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let mut other = AttestationFixture::new(image_default());
    assert_eq!(
        scene.adapter.attest_key(&other.admit()),
        Err(AttestationRefusal::ImageSealed)
    );
}

#[test]
fn fenced_sibling_allows_post_void_rebirth() {
    // A void wipes every staged claim, so a converted sibling whose
    // conversion is entirely fenced holds nothing left to
    // re-examine: a new key for the image binds and births above
    // the fence instead of refusing ImageSealed, so later births
    // still succeed after a fault/break/H3 void.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    // H3-loss void: fences every key and wipes staged proof without
    // invalidating the stream.
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    scene
        .seal_explicit(
            &loss,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("H3 loss voids");
    let fence = scene.adapter.consumed_through;
    let state = scene.adapter.keys.get(&proof.key).expect("fenced key");
    assert!(state.void_fence > 0);
    assert!(
        state.sealed_through <= state.void_fence,
        "the sibling conversion is entirely fenced"
    );
    let mut other = AttestationFixture::new(image_default());
    let rebind = scene
        .adapter
        .attest_key(&other.admit())
        .expect("fenced sibling rebirths");
    assert_ne!(rebind.key, proof.key);
    let grant = SessionBirthGrant::scripted(
        rebind,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    BootstrapReceipt::attest(&scene.adapter, &grant).expect("rebirth births above the fence");
}

#[test]
fn ended_unfenced_sibling_does_not_block_a_fresh_binding() {
    // The rebirth guard gates on liveness first: an ended sibling
    // holds no live conversion to re-examine, so a fresh binding
    // for the same image binds instead of refusing ImageSealed —
    // even with void_fence == 0, which alone never blocks.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    // End the sibling without any void: dead, registered, fenceless.
    scene
        .adapter
        .keys
        .edit()
        .get_mut(&proof.key)
        .expect("sealed key")
        .era_ended = true;
    scene.adapter.note_ended_mark(proof.key);
    {
        let state = scene.adapter.keys.get(&proof.key).expect("ended key");
        assert!(state.era_ended, "the sibling ended");
        assert_eq!(state.void_fence, 0, "no void ever fenced it");
        assert!(state.model_registered, "it converted before it ended");
    }
    assert!(
        !scene.adapter.key_is_live(proof.key),
        "an ended key is not live"
    );
    let mut other = AttestationFixture::new(image_default());
    let rebind = scene
        .adapter
        .attest_key(&other.admit())
        .expect("a fresh binding binds beside an ended unfenced sibling");
    assert_ne!(rebind.key, proof.key, "the fresh binding names a new key");
}

#[test]
fn reconverted_sibling_blocks_new_key() {
    // Fail-closed twin of the post-void rebirth above: once the
    // fenced sibling converts fresh history above its fence, it is
    // actively converting again, so a further new key refuses
    // ImageSealed as before.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    scene
        .seal_explicit(
            &loss,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("H3 loss voids");
    let fence = scene.adapter.consumed_through;
    // The void cleared admission claims: re-attest for the new history.
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let resume = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    scene.seal_at(&resume, 7).expect("post-void history seals");
    let state = scene.adapter.keys.get(&proof.key).expect("reconverted key");
    assert!(
        state.sealed_through > state.void_fence,
        "the sibling converts above its fence again"
    );
    let mut other = AttestationFixture::new(image_default());
    assert_eq!(
        scene.adapter.attest_key(&other.admit()),
        Err(AttestationRefusal::ImageSealed)
    );
}

#[test]
fn scoped_fenced_sibling_still_blocks_rebirth() {
    // Scoped fences never exempt rebirth: a watchdog scoped void wipes
    // only its slice (the global cut stays put), so a converted
    // sibling fenced by a scoped void still blocks a new key as
    // ImageSealed. Only a global void (fence plus advanced global
    // cut) clears the sibling's staged claims. (Global post-void
    // rebirth stays allowed: fenced_sibling_allows_post_void_rebirth.)
    use super::joint_driver::JointVoidScope;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let sign = function_id("C_Sign");
    // Sight the image as pre-existing before the key binds, so the
    // attach-observed birth below carries pre-cut history.
    let shape = begin_bytes(1, 1, create, 0);
    let mut affecting = ordinary_for(&shape, 0);
    affecting.slot = 99;
    affecting.target_function = sign;
    harness.ingest_ordinary(affecting);
    let proof = harness.attest();
    let begin = begin_bytes(1, 1, create, 0);
    harness.ingest(&begin);
    harness.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let birth = BootstrapReceipt::attest(
        harness.owner.adapter(),
        &SessionBirthGrant::scripted(
            proof,
            BirthKind::AttachObserved,
            1,
            harness.closure_generation(),
        ),
    )
    .expect("pre-existing image births as attach-observed");
    harness.seal_empty(&birth).expect("healthy receipt seals");
    {
        let state = harness
            .owner
            .adapter()
            .keys
            .get(&proof.key)
            .expect("sealed key");
        assert!(state.model_registered, "the sibling converted");
        assert!(state.sealed_through > 0, "the sibling sealed");
        assert_eq!(
            harness.owner.adapter().voided_through_for_test(),
            0,
            "nothing voided before the scoped break"
        );
    }
    // An unbound barrier the scoped void sheds.
    let barrier_image = (COOKIE + 2, EXEC + 2);
    let barrier = begin_bytes_image(1, 9, create, 0, barrier_image);
    harness.ingest(&barrier);
    assert!(
        harness.owner.adapter().has_seal_barrier(),
        "the unbound BEGIN bars seals before the void"
    );
    // Direct fixture ingests mark the stream broken; the watchdog
    // scenario models a linked lane with its stream position
    // intact, so clear the flag before the scoped break.
    harness.owner.adapter_mut().stream_broken = false;
    let key = proof.key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(true),
        "the scoped void applies"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    {
        let state = harness
            .owner
            .adapter()
            .keys
            .get(&proof.key)
            .expect("fenced key");
        assert!(state.void_fence > 0, "the scoped void fences the key");
        assert!(
            state.sealed_through <= state.void_fence,
            "the sibling conversion is entirely fenced"
        );
        assert!(state.model_registered, "the fence keeps the registration");
        assert_eq!(
            harness.owner.adapter().voided_through_for_test(),
            0,
            "the global void cut stays put across the scoped void"
        );
    }
    let mut other = AttestationFixture::new(image_default());
    assert_eq!(
        harness.owner.adapter_mut().attest_key(&other.admit()),
        Err(AttestationRefusal::ImageSealed),
        "a scoped-fenced sibling still blocks rebirth"
    );
}

#[test]
fn object_journal_sole_key_requires_admission_claim() {
    // Carryover 4: a sole KNOWN key does not prove a sole provider
    // instance. Staged calls convert only under an admission claim
    // — even with no sibling keys. An unclaimed staged call waits;
    // its H3 admission then lets the seal convert it.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, create, 0));
    scene.ingest(&begin_bytes(1, 2, create, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    let blocked = scene
        .seal(&bootstrap)
        .expect_err("unclaimed staged call waits");
    assert_eq!(blocked.gap, JournalGap::BoundNotReady);
    scene.attest();
    let success = scene.seal(&bootstrap).expect("claimed calls seal");
    assert_eq!(success.prefix.settled().len(), 2);
}

#[test]
fn object_journal_collection_binds_drain_session() {
    // C2: the drain↔domain association mints from the SESSION's own
    // producers (its retained EVENTS domain plus an admission its
    // authority minted) — a presented drain is checked, never
    // trusted. A foreign drain presented FIRST, with no setup at
    // all, refuses and consumes nothing (no association covers
    // it); the Session-minted grant then binds; the bound Session
    // drain collects and seals; a foreign drain presented after
    // still refuses. Binding an unattested domain, or rebinding a
    // bound one to a rotated identity, refuses loudly.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let fault = ScriptedFaultCell::steady(7);
    let bootstrap = scene.bootstrap(proof, 0);
    // FOREIGN FIRST with no setup at all: EVENTS 9 presented before
    // any grant mints refuses and consumes nothing.
    let foreign = begin_bytes(1, 2, create, 0);
    let mut drain = crate::events::EventDrain::over_test_domain(
        crate::events::ScriptedRecords::records(vec![foreign.to_vec()], 1),
        9,
    );
    let refused = scene
        .adapter
        .collect_from_drain(&mut drain, &scene.descriptors, None, &fault, 0);
    assert_eq!((refused.ingested, refused.ordinary), (0, 0));
    assert_eq!(refused.drain_domain, 9);
    assert_eq!(scene.adapter.consumed_through, 0);
    // Its audit refuses the seal without voiding staged proof.
    let mut source = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(0));
    let audit = JournalAuditReceipt::collect(&refused, &mut source, scene.closure_generation());
    let frontier = scene.adapter.consumed_frontier();
    let fresh = SessionBirthEvidence::scripted_for_receipt(&bootstrap);
    let failure = scene
        .seal_explicit(&audit, &bootstrap, frontier, fresh)
        .expect_err("first-presented foreign drain refuses");
    assert_eq!(failure.gap, JournalGap::DrainMismatch);
    assert!(
        !failure.affects_domain(bootstrap.domain()),
        "foreign drain refusal has no loss authority"
    );
    // Session authority mints the association from its retained
    // EVENTS domain (7) plus the admission: the grant carries the
    // producers' identities, and binding it is idempotent.
    let grant = scene.mint_drain_grant();
    assert_eq!(grant.domain_tag(), proof.key.domain_tag);
    assert_eq!(grant.events_id(), 7);
    scene.bind_session_drain();
    scene.bind_session_drain();
    // THE SESSION DRAIN collects and seals.
    let begin = begin_bytes(1, 1, create, 0);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    let collection = scene.collect_records(vec![begin.to_vec(), end.to_vec()], &fault);
    assert_eq!(collection.drain_domain, 7);
    scene
        .seal_collected(&bootstrap, &collection)
        .expect("own drain seals");
    // FOREIGN AFTER: still refuses and consumes nothing.
    let mut drain = crate::events::EventDrain::over_test_domain(
        crate::events::ScriptedRecords::records(vec![foreign.to_vec()], 1),
        9,
    );
    let refused = scene
        .adapter
        .collect_from_drain(&mut drain, &scene.descriptors, None, &fault, 0);
    assert_eq!((refused.ingested, refused.ordinary), (0, 0));
    assert_eq!(scene.adapter.consumed_through, 2);
    // Bind discipline: an unattested domain binds nothing, and a
    // bound domain never rebinds to a rotated EVENTS identity
    // (another Session incarnation's retained domain).
    let mut stranger = Scene::new(image_default());
    let grant = stranger.mint_drain_grant();
    assert_eq!(
        stranger.adapter.bind_session_drain(&grant),
        Err(DrainBindRefusal::DomainUnattested)
    );
    stranger.attest();
    stranger.bind_session_drain();
    let rotated_producers = crate::attach::SessionDrainProducers::test_pair(
        stranger.fixture.domain(),
        crate::events::EventsDomain::test_standin(13),
    );
    let rotated = SessionDrainGrant::observe(&rotated_producers, &stranger.fixture.admit())
        .expect("the stranger's own admission mints");
    assert_eq!(
        stranger.adapter.bind_session_drain(&rotated),
        Err(DrainBindRefusal::DrainConflict)
    );
}

#[test]
fn object_journal_drain_grant_refuses_spliced_foreign_pair() {
    // C2: the grant mints through the Session retaining BOTH the
    // native and EVENTS identities: one Session's producers paired
    // with another Session's admission refuse at mint — BEFORE any
    // valid binding exists, with no assumed-correct setup on the
    // foreign-first path. Each Session's own pair still mints.
    let mut scene_a = Scene::new(image_default());
    let mut scene_b = Scene::new(image_default());
    scene_b.retained_events = crate::events::EventsDomain::test_standin(11);
    let proof_a = scene_a.attest();
    let proof_b = scene_b.attest();
    assert_ne!(
        proof_a.key.domain_tag, proof_b.key.domain_tag,
        "scenes own distinct native domains"
    );
    let admitted_a = scene_a.fixture.admit();
    let admitted_b = scene_b.fixture.admit();
    let producers_a = scene_a.producers();
    let producers_b = scene_b.producers();
    assert_eq!(producers_a.events_id(), 7);
    assert_eq!(producers_b.events_id(), 11);
    // SPLICED FOREIGN FIRST in both directions: neither adapter
    // holds a binding yet, and the mint still refuses.
    assert_eq!(
        SessionDrainGrant::observe(&producers_b, &admitted_a),
        Err(DrainMintRefusal::ForeignAdmission)
    );
    assert_eq!(
        SessionDrainGrant::observe(&producers_a, &admitted_b),
        Err(DrainMintRefusal::ForeignAdmission)
    );
    // Each Session's own pair mints and binds.
    scene_a.bind_session_drain();
    scene_b.bind_session_drain();
}

#[test]
fn object_journal_h3_disposition_requires_complete_disposition() {
    // C5: H3 disposition is minted from the finalizer's complete
    // state, never a maximum token. Staged positions certify only
    // their batch's maximum; route-waiting, unpublished and shed
    // positions ride along explicitly; negatives and exhaustion
    // dispose as loss; and the seal enforces coverage in H0's own
    // position space.
    use crate::inventory_semantics::LaneNegative;

    let genesis = H3DispositionEvidence::genesis();
    // A later joined outcome while earlier routing pends: the
    // batch maximum is 2 but position 1 is undisposed. The
    // evidence carries both facts; it never claims 2 disposed.
    let evidence = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(2)],
        Some(1),
        None,
        None,
        false,
        &genesis,
        0,
    );
    assert!(matches!(
        evidence,
        H3DispositionEvidence::Clean {
            staged_max: 2,
            pending_floor: Some(1),
        }
    ));
    // The maximum is monotone over previous evidence; the pending
    // floor is always the current one.
    let next = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(1), Some(3)],
        None,
        None,
        None,
        false,
        &evidence,
        0,
    );
    assert!(matches!(
        next,
        H3DispositionEvidence::Clean {
            staged_max: 3,
            pending_floor: None,
        }
    ));
    // Shed positions never certify: the minimum shed is a loss
    // barrier, even above the staged maximum.
    let shed = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(4)],
        None,
        Some(9),
        None,
        false,
        &genesis,
        0,
    );
    assert!(matches!(
        shed,
        H3DispositionEvidence::StagedLoss { barrier: 9 }
    ));
    // An unpositioned staged outcome means the H0 allocator is
    // exhausted: permanent, not a waitable gap.
    let dead = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(4), None],
        None,
        None,
        None,
        false,
        &genesis,
        0,
    );
    assert!(matches!(dead, H3DispositionEvidence::Exhausted));
    // Staged negatives are loss barriers; a refused collection
    // disposes nothing.
    for (negatives, barrier) in [
        (vec![LaneNegative::CutBarrier { ordinal: 5 }], 5),
        (
            vec![
                LaneNegative::CutBarrier { ordinal: 5 },
                LaneNegative::CutBarrier { ordinal: 3 },
            ],
            3,
        ),
    ] {
        let loss = H3DispositionEvidence::from_finalizer_batch(
            &negatives,
            &[Some(9)],
            None,
            None,
            None,
            false,
            &genesis,
            0,
        );
        assert!(matches!(loss, H3DispositionEvidence::StagedLoss { barrier: b } if b == barrier));
    }
    // Exhaustion sticks: later batches cannot revive the allocator.
    let after = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(10)],
        None,
        None,
        None,
        false,
        &dead,
        0,
    );
    assert!(matches!(after, H3DispositionEvidence::Exhausted));
    // An unacknowledged loss barrier persists across a clean
    // batch: only the seal's explicit void releases the next mint
    // into Clean, restarting the certified maximum above the voided
    // barrier.
    let unacked = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(10)],
        None,
        None,
        None,
        false,
        &shed,
        0,
    );
    assert!(matches!(
        unacked,
        H3DispositionEvidence::StagedLoss { barrier: 9 }
    ));
    let recovered = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(10)],
        None,
        None,
        None,
        false,
        &shed,
        10,
    );
    assert!(matches!(
        recovered,
        H3DispositionEvidence::Clean {
            staged_max: 10,
            pending_floor: None,
        }
    ));
}

#[test]
fn object_journal_h3_acknowledged_loss_covers_a_quiet_voided_interval() {
    let loss = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(7), Some(9)],
        None,
        Some(7),
        None,
        false,
        &H3DispositionEvidence::genesis(),
        0,
    );
    assert!(matches!(
        loss,
        H3DispositionEvidence::StagedLoss { barrier: 7 }
    ));

    // The actual seal's exclusive acknowledgement disposes the whole
    // interval below12. No fresh outcome is needed to dispose it again.
    let recovered =
        H3DispositionEvidence::from_finalizer_batch(&[], &[], None, None, None, false, &loss, 12);
    assert!(
        matches!(
            recovered,
            H3DispositionEvidence::Clean {
                staged_max: 11,
                pending_floor: None
            }
        ),
        "an acknowledged quiet interval must not await new calls: {recovered:?}"
    );
}

#[test]
fn object_journal_h3_void_recovery_retains_pending_floors_and_new_loss() {
    let loss = H3DispositionEvidence::StagedLoss { barrier: 7 };
    let pending = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[],
        Some(8),
        None,
        Some(10),
        false,
        &loss,
        12,
    );
    assert!(
        matches!(
            pending,
            H3DispositionEvidence::Clean {
                staged_max: 11,
                pending_floor: Some(8)
            }
        ),
        "a void acknowledgement cannot erase retained work: {pending:?}"
    );

    let unacknowledged =
        H3DispositionEvidence::from_finalizer_batch(&[], &[], None, None, None, false, &loss, 7);
    assert!(matches!(
        unacknowledged,
        H3DispositionEvidence::StagedLoss { barrier: 7 }
    ));

    let new_loss = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(13)],
        None,
        Some(13),
        None,
        false,
        &loss,
        12,
    );
    assert!(matches!(
        new_loss,
        H3DispositionEvidence::StagedLoss { barrier: 13 }
    ));
    let exhausted =
        H3DispositionEvidence::from_finalizer_batch(&[], &[], None, None, None, true, &loss, 12);
    assert!(matches!(exhausted, H3DispositionEvidence::Exhausted));
}

#[test]
fn object_journal_h3_clean_keeps_unpublished_floor() {
    // The unpublished floor is a fail-safe guard no production
    // path reaches today; pin it at the function level so dropping
    // it fails here instead of surviving silently.
    let genesis = H3DispositionEvidence::genesis();
    let clean = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(5)],
        None,
        None,
        Some(3),
        false,
        &genesis,
        0,
    );
    assert!(
        matches!(
            clean,
            H3DispositionEvidence::Clean {
                staged_max: 5,
                pending_floor: Some(3)
            }
        ),
        "the unpublished floor survives below the staged maximum: {clean:?}"
    );
}

#[test]
fn object_journal_h3_loss_acknowledgement_gates_clean_transition() {
    // N1: loss at position 1, then a clean batch through 2. Without
    // the seal's acknowledgement the barrier persists (never a
    // silent Clean); the acknowledged twin transitions.
    let genesis = H3DispositionEvidence::genesis();
    let loss = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(1)],
        None,
        Some(1),
        None,
        false,
        &genesis,
        0,
    );
    assert!(matches!(
        loss,
        H3DispositionEvidence::StagedLoss { barrier: 1 }
    ));
    let unacked = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(2)],
        None,
        None,
        None,
        false,
        &loss,
        0,
    );
    assert!(
        matches!(unacked, H3DispositionEvidence::StagedLoss { barrier: 1 }),
        "unacknowledged loss persists: {unacked:?}"
    );
    let acked = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(2)],
        None,
        None,
        None,
        false,
        &loss,
        2,
    );
    assert!(matches!(
        acked,
        H3DispositionEvidence::Clean {
            staged_max: 2,
            pending_floor: None,
        }
    ));
}

#[test]
fn object_journal_seal_acknowledges_h3_loss_through_finalizer() {
    // C3 (+carryover 5 + N1): the PRODUCTION joint tick drives the
    // wired path through the ACTUAL H3 finalizer. The finalizer
    // mints a loss; the tick takes it (never caller-supplied),
    // audits, seals, voids and forwards the voided watermark to the
    // finalizer through production code — the test never touches
    // collect/audit/seal/acknowledge. The next mint releases into
    // Clean so genuinely new history seals. A tick with no fresh
    // batch waits on genesis evidence.
    use crate::attach::{BackendSelection, Scope};
    use crate::discovery::caller_registry::{OsProcessSource, RegistryLimits};
    use crate::discovery::engine::inventory_coordinator::InventoryCoordinator;
    use crate::discovery::hooks::HookRegistry;
    use crate::inventory_semantics::{AttestedSemanticLane, SemanticBatch};
    use crate::semantic_capture::{Invalidation, InvalidationScope, TickOutcome, TickReport};
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let pid = std::process::id();
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(pid),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    // The lane runs on its own attested subset; the scene keeps
    // its fixture for admission claims across the void.
    let mut lane_fixture = AttestationFixture::new(image_default());
    let mut lane = AttestedSemanticLane::start(
        lane_fixture.take_subset(),
        &Scope::Pid(pid),
        BackendSelection::Auto,
    )
    .expect("shell lane starts");
    let detailed = lane.domain();
    let commit = |coordinator: &mut InventoryCoordinator<OsProcessSource>,
                  lane: &mut AttestedSemanticLane,
                  report: TickReport| {
        let batch = SemanticBatch::from_tick_report(detailed, report, Vec::new(), 130).unwrap();
        coordinator.stage_semantic_batch(batch);
        coordinator
            .commit_batch_with_semantics(false, Some(lane))
            .unwrap();
    };
    let invalidation = |position: u64| {
        TickOutcome::Invalidation(Invalidation::scripted(
            detailed,
            InvalidationScope::CoverageFailed,
            Some(position),
        ))
    };
    let create = function_id("C_CreateObject");
    let fault = ScriptedFaultCell::steady(7);
    // The Session drain holds both quanta; the tick consumes two
    // records per quantum through the real dispatch poll. The tick
    // performs the first bind itself (no manual pre-bind).
    let producers = scene.producers();
    let first = begin_bytes(1, 1, create, 0);
    let next = begin_bytes(1, 2, create, 0);
    let mut drain = crate::events::EventDrain::over_test_domain(
        crate::events::ScriptedRecords::records(
            vec![
                first.to_vec(),
                end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50).to_vec(),
                next.to_vec(),
                end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60).to_vec(),
            ],
            4,
        ),
        7,
    );
    // Quantum 1: journal history plus a finalizer loss barrier below
    // the collection watermark. The tick takes the loss, voids,
    // reports the voided watermark and forwards it to the finalizer.
    commit(
        &mut coordinator,
        &mut lane,
        TickReport::scripted_with_disposition(
            vec![invalidation(2)],
            Vec::new(),
            None,
            Some(1),
            false,
        ),
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let mut births =
        ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap));
    let admitted = scene.fixture.admit();
    let failure = {
        let mut tick = JointSealTick::wire(
            &mut scene.adapter,
            &mut scene.model,
            &mut drain,
            &scene.descriptors,
            &fault,
            &mut coordinator,
            scene.fixture.attachment(),
            &producers,
        );
        tick.tick(Some(2), 0, &bootstrap, &admitted, &mut births)
            .expect_err("taken loss voids")
    };
    assert_eq!(failure.gap, JournalGap::H3Loss);
    assert_eq!(failure.h3_voided, Some(3));
    // A real void already disposed every position below3. With no
    // further calls, an empty finalizer batch must cover that exact
    // acknowledged prefix instead of waiting for a new position.
    commit(
        &mut coordinator,
        &mut lane,
        TickReport::scripted_with_disposition(Vec::new(), Vec::new(), None, None, false),
    );
    let quiet = coordinator.take_h3_disposition();
    assert!(
        matches!(
            quiet,
            H3DispositionEvidence::Clean {
                staged_max: 2,
                pending_floor: None
            }
        ),
        "the actual seal acknowledgement must release quiet coverage: {quiet:?}"
    );
    // Quantum 2: a clean finalizer batch releases into Clean past
    // the acknowledged barrier, and genuinely new journal history
    // seals above the void fence. The void cleared admission
    // claims: re-attest for the new history. No manual
    // acknowledgement anywhere: the tick forwarded quantum 1's
    // report through production code.
    let paired_end = end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60);
    let JournalRecord::End(paired_end) =
        decode_journal_record(&paired_end, &scene.descriptors).unwrap()
    else {
        panic!("paired END")
    };
    let admitted_return = scene
        .fixture
        .admit_original_event("C_CreateObject", paired_end.payload_base().event);
    scene
        .adapter
        .attest_key(&admitted_return)
        .expect("new exact return attests after void");
    commit(
        &mut coordinator,
        &mut lane,
        TickReport::scripted_with_disposition(vec![invalidation(4)], Vec::new(), None, None, false),
    );
    let fence = scene.adapter.consumed_through;
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let resume = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let mut births = ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&resume));
    let admitted = scene.fixture.admit();
    let recovered = {
        let mut tick = JointSealTick::wire(
            &mut scene.adapter,
            &mut scene.model,
            &mut drain,
            &scene.descriptors,
            &fault,
            &mut coordinator,
            scene.fixture.attachment(),
            &producers,
        );
        tick.tick(Some(2), 0, &resume, &admitted, &mut births)
            .expect("acknowledged history seals")
    };
    assert_eq!(recovered.prefix.settled().len(), 1);
    // No fresh batch minted: the take yields genesis and the tick
    // waits for coverage instead of certifying across a gap.
    let mut births = ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&resume));
    let admitted = scene.fixture.admit();
    let failure = {
        let mut tick = JointSealTick::wire(
            &mut scene.adapter,
            &mut scene.model,
            &mut drain,
            &scene.descriptors,
            &fault,
            &mut coordinator,
            scene.fixture.attachment(),
            &producers,
        );
        tick.tick(Some(2), 0, &resume, &admitted, &mut births)
            .expect_err("stale evidence waits")
    };
    assert_eq!(failure.gap, JournalGap::H3Pending);
}

#[test]
fn object_journal_h3_acknowledgement_checks_retained_session() {
    use crate::discovery::caller_registry::{OsProcessSource, RegistryLimits};
    use crate::discovery::engine::inventory_coordinator::InventoryCoordinator;

    struct HeldAcknowledgement(Option<H3VoidAcknowledgement>);
    impl H3EvidenceSource for HeldAcknowledgement {
        fn take_h3_disposition(&mut self) -> H3DispositionEvidence {
            H3DispositionEvidence::scripted_loss(1)
        }
    }
    impl H3FinalizerPort for HeldAcknowledgement {
        fn acknowledge_h3_void(&mut self, acknowledgement: H3VoidAcknowledgement) {
            assert!(self.0.replace(acknowledgement).is_none());
        }
    }

    for mismatch in 0..4 {
        // Native I/O is substituted by the existing algorithm scene. The
        // actual JointSealTick alone mints each move-only acknowledgement.
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let producers = scene.producers();
        let begin = begin_bytes(1, 1, function_id("C_CreateObject"), 0);
        let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
        let mut drain = crate::events::EventDrain::over_test_domain(
            crate::events::ScriptedRecords::records([begin.to_vec(), end.to_vec()], 2),
            7,
        );
        let fault = ScriptedFaultCell::steady(7);
        let bootstrap = scene.bootstrap(proof, 0);
        let mut births =
            ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap));
        let admitted = scene.fixture.admit();
        let mut held = HeldAcknowledgement(None);
        let failure = JointSealTick::wire(
            &mut scene.adapter,
            &mut scene.model,
            &mut drain,
            &scene.descriptors,
            &fault,
            &mut held,
            scene.fixture.attachment(),
            &producers,
        )
        .tick(Some(2), 0, &bootstrap, &admitted, &mut births)
        .expect_err("real seal loss mints a void acknowledgement");
        assert_eq!(failure.gap, JournalGap::H3Loss);
        let voided = failure.h3_voided.unwrap();
        let target = match mismatch {
            0 => producers.clone(),
            1 => crate::attach::SessionDrainProducers::test_pair(
                NativeDomainId::mint(),
                scene.retained_events.clone(),
            ),
            2 => crate::attach::SessionDrainProducers::test_pair(
                producers.native_domain(),
                crate::events::EventsDomain::test_standin(8),
            ),
            _ => crate::attach::SessionDrainProducers::test_pair(
                producers.native_domain(),
                crate::events::EventsDomain::test_standin(producers.events_id()),
            ),
        };
        let mut coordinator = InventoryCoordinator::new(
            crate::attach::Scope::Pid(std::process::id()),
            crate::discovery::hooks::HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
        )
        .unwrap();
        coordinator
            .session_h3_finalizer(&target)
            .unwrap()
            .acknowledge_h3_void(held.0.take().unwrap());
        assert_eq!(
            coordinator.reference_h3_acknowledged_below(),
            if mismatch == 0 { voided } else { 0 },
            "only the exact retained native/EVENTS pair may mutate its H0 namespace"
        );
    }
}

/// The owner's disjoint split wires the staged seal tick: the
/// adapter/model pair from `parts()` is exactly what `wire` takes.
/// Construction alone compiles here; the tick itself stays gated
/// (no `tick`/`tick_collected` call). The read/write model borrows
/// share that same model identity.
#[test]
fn joint_capture_owner_parts_wire_the_seal_tick_without_ticking() {
    use super::joint_driver::JointCaptureOwner;
    use crate::semantics_edge::resources::SemanticResourcePool;

    struct WiredOnlyFinalizer;
    impl H3EvidenceSource for WiredOnlyFinalizer {
        fn take_h3_disposition(&mut self) -> H3DispositionEvidence {
            H3DispositionEvidence::genesis()
        }
    }
    impl H3FinalizerPort for WiredOnlyFinalizer {
        fn acknowledge_h3_void(&mut self, _acknowledgement: H3VoidAcknowledgement) {
            unreachable!("wired but never ticked");
        }
    }

    let scene = Scene::new(image_default());
    let producers = scene.producers();
    let mut drain = crate::events::EventDrain::over_test_domain(
        crate::events::ScriptedRecords::records([], 0),
        7,
    );
    let fault = ScriptedFaultCell::steady(7);
    let mut finalizer = WiredOnlyFinalizer;
    let pool = SemanticResourcePool::default();
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    {
        let (adapter, model) = owner.parts();
        let _tick = JointSealTick::wire(
            adapter,
            model,
            &mut drain,
            &scene.descriptors,
            &fault,
            &mut finalizer,
            scene.fixture.attachment(),
            &producers,
        );
    }
    assert_eq!(
        owner.ledger().census(),
        0,
        "wiring borrows without charging or ticking"
    );
    let model_via_parts = {
        let (_, model) = owner.parts();
        std::ptr::from_ref(&*model)
    };
    assert_eq!(
        model_via_parts,
        std::ptr::from_ref(owner.model()),
        "parts() and model() borrow the capture's one model"
    );
    let model_mut_via_parts = {
        let (_, model) = owner.parts();
        std::ptr::from_mut(&mut *model)
    };
    assert_eq!(
        model_mut_via_parts,
        std::ptr::from_mut(owner.model_mut()),
        "parts() and model_mut() lend the capture's one model"
    );
}

#[test]
fn object_journal_joint_tick_forwards_void_report() {
    // C3: the production tick forwards the seal's void report to
    // the finalizer exactly once, and only on a voiding seal. A
    // recording fake finalizer takes scripted evidence and records
    // every acknowledgement.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    struct RecordingFinalizer {
        next: H3DispositionEvidence,
        acked: Vec<H3VoidAcknowledgement>,
    }

    impl H3EvidenceSource for RecordingFinalizer {
        fn take_h3_disposition(&mut self) -> H3DispositionEvidence {
            std::mem::replace(&mut self.next, H3DispositionEvidence::genesis())
        }
    }

    impl H3FinalizerPort for RecordingFinalizer {
        fn acknowledge_h3_void(&mut self, acknowledgement: H3VoidAcknowledgement) {
            self.acked.push(acknowledgement);
        }
    }

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    // The tick performs the first bind itself (no manual pre-bind).
    let producers = scene.producers();
    let create = function_id("C_CreateObject");
    let fault = ScriptedFaultCell::steady(7);
    let first = begin_bytes(1, 1, create, 0);
    let next = begin_bytes(1, 2, create, 0);
    let mut drain = crate::events::EventDrain::over_test_domain(
        crate::events::ScriptedRecords::records(
            vec![
                first.to_vec(),
                end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50).to_vec(),
                next.to_vec(),
                end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60).to_vec(),
            ],
            4,
        ),
        7,
    );
    // A voiding seal forwards its report exactly once.
    let mut finalizer = RecordingFinalizer {
        next: H3DispositionEvidence::scripted_loss(1),
        acked: Vec::new(),
    };
    let bootstrap = scene.bootstrap(proof, 0);
    let mut births =
        ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap));
    let admitted = scene.fixture.admit();
    let failure = {
        let mut tick = JointSealTick::wire(
            &mut scene.adapter,
            &mut scene.model,
            &mut drain,
            &scene.descriptors,
            &fault,
            &mut finalizer,
            scene.fixture.attachment(),
            &producers,
        );
        tick.tick(Some(2), 0, &bootstrap, &admitted, &mut births)
            .expect_err("taken loss voids")
    };
    assert_eq!(failure.gap, JournalGap::H3Loss);
    assert_eq!(finalizer.acked.len(), 1);
    let acknowledgement = finalizer.acked.pop().unwrap();
    let voided = failure.h3_voided.expect("void report");
    assert_eq!(acknowledgement.for_producers(&producers), Some(voided));
    // A clean seal acknowledges nothing. The clean evidence covers
    // the post-quantum watermark (fence + 2 records).
    let fence = scene.adapter.consumed_through;
    let mut finalizer = RecordingFinalizer {
        next: H3DispositionEvidence::scripted_clean(fence + 2),
        acked: Vec::new(),
    };
    let paired_end = end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60);
    let JournalRecord::End(paired_end) =
        decode_journal_record(&paired_end, &scene.descriptors).unwrap()
    else {
        panic!("paired END")
    };
    let admitted_return = scene
        .fixture
        .admit_original_event("C_CreateObject", paired_end.payload_base().event);
    scene
        .adapter
        .attest_key(&admitted_return)
        .expect("new physical return attests");
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let resume = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let mut births = ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&resume));
    let admitted = scene.fixture.admit();
    let mut tick = JointSealTick::wire(
        &mut scene.adapter,
        &mut scene.model,
        &mut drain,
        &scene.descriptors,
        &fault,
        &mut finalizer,
        scene.fixture.attachment(),
        &producers,
    );
    tick.tick(Some(2), 0, &resume, &admitted, &mut births)
        .expect("clean history seals");
    assert!(finalizer.acked.is_empty(), "clean seals ack nothing");
}

#[test]
fn object_journal_joint_tick_refuses_foreign_admission() {
    // C2: the joint tick mints from its retained producers plus
    // the quantum's admission, so a foreign admission refuses the
    // quantum with DrainMismatch before anything is collected —
    // one Session's history never collects under another's key.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let producers = scene.producers();
    let mut stranger = Scene::new(image_default());
    stranger.attest();
    let foreign = stranger.fixture.admit();
    let create = function_id("C_CreateObject");
    let fault = ScriptedFaultCell::steady(7);
    let first = begin_bytes(1, 1, create, 0);
    let mut drain = crate::events::EventDrain::over_test_domain(
        crate::events::ScriptedRecords::records(
            vec![
                first.to_vec(),
                end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50).to_vec(),
            ],
            2,
        ),
        7,
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let mut births =
        ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap));
    struct RefusingFinalizer;
    impl H3EvidenceSource for RefusingFinalizer {
        fn take_h3_disposition(&mut self) -> H3DispositionEvidence {
            H3DispositionEvidence::genesis()
        }
    }
    impl H3FinalizerPort for RefusingFinalizer {
        fn acknowledge_h3_void(&mut self, _acknowledgement: H3VoidAcknowledgement) {
            unreachable!("the foreign quantum refuses before any void report");
        }
    }
    let mut finalizer = RefusingFinalizer;
    let mut tick = JointSealTick::wire(
        &mut scene.adapter,
        &mut scene.model,
        &mut drain,
        &scene.descriptors,
        &fault,
        &mut finalizer,
        scene.fixture.attachment(),
        &producers,
    );
    let failure = tick
        .tick(Some(2), 0, &bootstrap, &foreign, &mut births)
        .expect_err("foreign admission refuses the quantum");
    assert_eq!(failure.gap, JournalGap::DrainMismatch);
    assert_eq!(scene.adapter.consumed_through, 0, "nothing collected");
}

#[test]
fn object_journal_seal_enforces_h3_quantum_coverage() {
    // C5: the seal enforces H3 coverage in H0's position space
    // against the collection's allocation watermark — never by
    // comparing H0 tokens to journal ordinals. Short staging or
    // pending below the watermark waits; a loss below it voids
    // once and forgives on re-presentation; exhaustion stops.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    fn scene_with_history() -> (Scene, BootstrapReceipt) {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
        let bootstrap = scene.bootstrap(proof, 0);
        (scene, bootstrap)
    }
    fn audit(scene: &Scene, h3: H3DispositionEvidence, h0_below: u64) -> JournalAuditReceipt {
        JournalAuditReceipt::scripted_h0(7, 7, None, 0, h3, scene.closure_generation(), h0_below)
    }
    // Staged short of the watermark waits.
    let (mut scene, bootstrap) = scene_with_history();
    let frontier = scene.adapter.consumed_frontier();
    let short = audit(&scene, H3DispositionEvidence::scripted_clean(4), 6);
    let failure = scene
        .seal_explicit(
            &short,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("short staging waits");
    assert_eq!(failure.gap, JournalGap::H3Pending);
    // Pending below the watermark waits even at full staging.
    let pending = audit(
        &scene,
        H3DispositionEvidence::scripted_clean_pending(9, Some(5)),
        6,
    );
    let failure = scene
        .seal_explicit(
            &pending,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("pending below the watermark waits");
    assert_eq!(failure.gap, JournalGap::H3Pending);
    // Full coverage seals.
    let covered = audit(
        &scene,
        H3DispositionEvidence::scripted_clean_pending(9, Some(6)),
        6,
    );
    scene
        .seal_explicit(
            &covered,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect("covered quantum seals");
    // A loss below the watermark voids once...
    let (mut scene, bootstrap) = scene_with_history();
    let frontier = scene.adapter.consumed_frontier();
    let loss = audit(&scene, H3DispositionEvidence::scripted_loss(2), 6);
    let failure = scene
        .seal_explicit(
            &loss,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("loss below the watermark voids");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    // ...is forgiven on re-presentation (the seal waits for clean
    // evidence instead of voiding twice)...
    let failure = scene
        .seal_explicit(
            &loss,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("forgiven loss waits");
    assert_eq!(failure.gap, JournalGap::H3Pending);
    // ...while a loss above the watermark waits without voiding.
    let above = audit(&scene, H3DispositionEvidence::scripted_loss(9), 6);
    let failure = scene
        .seal_explicit(
            &above,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("loss above the watermark waits");
    assert_eq!(failure.gap, JournalGap::H3Pending);
    // Exhaustion stops the adapter permanently.
    let (mut scene, bootstrap) = scene_with_history();
    let frontier = scene.adapter.consumed_frontier();
    let dead = audit(&scene, H3DispositionEvidence::scripted_exhausted(), 6);
    let failure = scene
        .seal_explicit(
            &dead,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("exhaustion stops");
    assert_eq!(failure.gap, JournalGap::H3Exhausted);
    let stopped = scene.seal(&bootstrap).expect_err("stopped adapter refuses");
    assert_eq!(stopped.gap, JournalGap::Stopped);
}

#[test]
fn object_journal_fault_continuity_chains_across_collections() {
    // C6: the checked fault chains cumulatively, not just within one
    // collection. A fault that moves between collections (7,7 then
    // 8,8) no longer voids: the audit absorbs the move (pin 8,
    // chain site), then the seal waits for the new history's
    // attribution (fail closed, no void). A repeat seal still
    // waits on a clean audit: the pin holds with no new absorb.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal passes");
    assert_eq!(scene.adapter.last_fault, Some(7));
    let second = begin_bytes(1, 2, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let frontier = scene.adapter.consumed_frontier();
    let moved = JournalAuditReceipt::scripted(
        8,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    let failure = scene
        .seal_explicit(
            &moved,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("inter-collection fault move waits for attribution");
    assert_eq!(failure.gap, JournalGap::BoundNotReady);
    assert_eq!(
        scene.adapter.last_seal_wait(),
        crate::semantics_objects::journal::SealWait::AttributionPending
    );
    assert_eq!(scene.adapter.last_fault, Some(8));
    assert_eq!(scene.adapter.audit_fault_absorbed_chain, 1);
    assert_eq!(scene.adapter.audit_fault_absorbed_reread, 0);
    assert_eq!(scene.adapter.void_audit, 0);
    // A repeat seal still waits for the same attribution on a
    // clean audit: the pin holds, nothing voids, and no new
    // absorb counts.
    let repeat = scene
        .seal_explicit(
            &moved,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("repeat seal still waits for attribution");
    assert_eq!(repeat.gap, JournalGap::BoundNotReady);
    assert_eq!(scene.adapter.last_fault, Some(8));
    assert_eq!(scene.adapter.audit_fault_absorbed_chain, 1);
    assert_eq!(scene.adapter.audit_fault_absorbed_reread, 0);
    assert_eq!(scene.adapter.void_audit, 0);
}

#[test]
fn object_journal_seal_rereads_fault_at_seal_time() {
    // C6: the seal re-reads the native fault cell at seal time. A
    // clean collection pair that moved before the seal absorbs;
    // the fresh reading becomes the new baseline.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let moved = ScriptedFaultCell::steady(8);
    scene
        .adapter
        .seal(
            &mut scene.model,
            &audit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect("seal-time fault move absorbs");
    assert_eq!(scene.adapter.audit_fault_absorbed_reread, 1);
    assert_eq!(scene.adapter.last_fault, Some(8));
    // The fresh baseline holds: the old epoch no longer chains.
    let stale = scene
        .adapter
        .seal(
            &mut scene.model,
            &audit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &ScriptedFaultCell::steady(7),
        )
        .expect_err("stale epoch refuses");
    assert_eq!(stale.gap, JournalGap::FaultChanged);
}

#[test]
fn object_journal_reader_discards_void_the_seal() {
    // C6: the retained reader surfaces consumed discards, and a
    // collection spanning one voids the seal (lost history is never
    // silently skipped). A clean re-collection seals new history
    // above the fence.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    scene.bind_session_drain();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    let mut script = BusyScript::new(vec![begin.to_vec(), end.to_vec()]);
    script.discard_bump = Some((1, 1));
    let mut drain = crate::events::EventDrain::over_test_domain(script, 7);
    let fault = ScriptedFaultCell::steady(7);
    let collection =
        scene
            .adapter
            .collect_from_drain(&mut drain, &scene.descriptors, None, &fault, 0);
    assert_eq!(collection.discarded_delta, 1);
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal_collected(&bootstrap, &collection)
        .expect_err("spanned discards void");
    assert_eq!(failure.gap, JournalGap::Discarded);
    // A clean re-collection seals genuinely new history above the
    // fence. The void cleared admission claims: re-attest.
    let fence = scene.adapter.consumed_through;
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    let next_end = end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60);
    scene.prepare_record_claims(&[next.to_vec(), next_end.to_vec()]);
    let script = BusyScript::new(vec![next.to_vec(), next_end.to_vec()]);
    let mut drain = crate::events::EventDrain::over_test_domain(script, 7);
    let collection = scene.adapter.collect_from_drain(
        &mut drain,
        &scene.descriptors,
        None,
        &fault,
        scene.fixture.h0_allocated_below(),
    );
    assert_eq!(collection.discarded_delta, 0);
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let resume = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let recovered = scene
        .seal_collected(&resume, &collection)
        .expect("clean history seals");
    assert_eq!(recovered.prefix.settled().len(), 1);
}

#[test]
fn object_journal_failed_birth_take_refuses_without_void() {
    // C1: the seal pulls one fresh birth observation per seal; a
    // failed take refuses without voiding (the next tick takes
    // again), exactly like unverified native evidence.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    struct FailingBirthSource;

    impl BirthEvidenceSource for FailingBirthSource {
        fn take_birth_evidence(
            &mut self,
        ) -> Result<SessionBirthEvidence, crate::attach::BirthObservationRefusal> {
            Err(crate::attach::BirthObservationRefusal::CustodyLost)
        }
    }

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let cell = ScriptedFaultCell::steady(audit.fault_after);
    let mut failing = FailingBirthSource;
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &audit,
            &bootstrap,
            frontier,
            &mut failing,
            &cell,
        )
        .expect_err("failed take refuses");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    assert_eq!(failure.h3_voided, None);
    // Nothing voided: a fresh take seals the same staged history.
    let success = scene.seal(&bootstrap).expect("fresh take seals");
    assert_eq!(success.prefix.settled().len(), 1);
}

/// Bootstrap-arm diagnostics: every take-failure refusal variant maps to a
/// distinct slot named for itself, and likewise for every
/// re-verify refusal. The matches are exhaustive, so a new
/// variant fails to compile until it is placed and named.
#[test]
fn seal_bootstrap_arm_names_cover_every_variant() {
    use crate::attach::BirthObservationRefusal as Take;
    let takes = [
        Take::CurrentPartition,
        Take::StreamCut,
        Take::AbsenceHistory,
        Take::MarkerNotReady,
        Take::LatchTripped,
        Take::SpentExhausted,
        Take::CustodyLost,
        Take::AttachmentMismatch,
        Take::MarkerPublished,
        Take::RowUnreadable,
        Take::BindingMismatch,
        Take::GenerationMismatch,
        Take::AppearanceForeign,
        Take::AppearanceNotAdvanced,
        Take::AppearanceRejected,
        Take::NegativeFenceMismatch,
        Take::RetainedWitnessMismatch,
        Take::EpochDrift,
        Take::CaptureDrift,
        Take::WitnessStale,
        Take::TakeDeadline,
        Take::SessionBorrowed,
        Take::Stopped,
        Take::AuthorityExhausted,
        Take::CoverageFailed,
    ];
    assert_eq!(takes.len(), SealBootstrapCounts::TAKE_ARMS);
    let mut seen = [false; SealBootstrapCounts::TAKE_ARMS];
    for refusal in takes {
        let index = SealBootstrapCounts::take_index(refusal);
        assert!(
            index < SealBootstrapCounts::TAKE_ARMS,
            "{refusal:?} past its table"
        );
        assert!(!seen[index], "{refusal:?} collides on slot {index}");
        seen[index] = true;
        let name = SealBootstrapCounts::take_arm_name(index);
        match refusal {
            Take::CurrentPartition => assert_eq!((index, name), (0, Some("CurrentPartition"))),
            Take::StreamCut => assert_eq!((index, name), (1, Some("StreamCut"))),
            Take::AbsenceHistory => assert_eq!((index, name), (2, Some("AbsenceHistory"))),
            Take::MarkerNotReady => assert_eq!((index, name), (3, Some("MarkerNotReady"))),
            Take::LatchTripped => assert_eq!((index, name), (4, Some("LatchTripped"))),
            Take::SpentExhausted => assert_eq!((index, name), (5, Some("SpentExhausted"))),
            Take::CustodyLost => assert_eq!((index, name), (6, Some("CustodyLost"))),
            Take::AttachmentMismatch => {
                assert_eq!((index, name), (7, Some("AttachmentMismatch")))
            }
            Take::MarkerPublished => assert_eq!((index, name), (8, Some("MarkerPublished"))),
            Take::RowUnreadable => assert_eq!((index, name), (9, Some("RowUnreadable"))),
            Take::BindingMismatch => assert_eq!((index, name), (10, Some("BindingMismatch"))),
            Take::GenerationMismatch => {
                assert_eq!((index, name), (11, Some("GenerationMismatch")))
            }
            Take::AppearanceForeign => {
                assert_eq!((index, name), (12, Some("AppearanceForeign")))
            }
            Take::AppearanceNotAdvanced => {
                assert_eq!((index, name), (13, Some("AppearanceNotAdvanced")))
            }
            Take::AppearanceRejected => {
                assert_eq!((index, name), (14, Some("AppearanceRejected")))
            }
            Take::NegativeFenceMismatch => {
                assert_eq!((index, name), (15, Some("NegativeFenceMismatch")))
            }
            Take::RetainedWitnessMismatch => {
                assert_eq!((index, name), (16, Some("RetainedWitnessMismatch")))
            }
            Take::EpochDrift => assert_eq!((index, name), (17, Some("EpochDrift"))),
            Take::CaptureDrift => assert_eq!((index, name), (18, Some("CaptureDrift"))),
            Take::WitnessStale => assert_eq!((index, name), (19, Some("WitnessStale"))),
            Take::TakeDeadline => assert_eq!((index, name), (20, Some("TakeDeadline"))),
            Take::SessionBorrowed => {
                assert_eq!((index, name), (21, Some("SessionBorrowed")))
            }
            Take::Stopped => assert_eq!((index, name), (22, Some("Stopped"))),
            Take::AuthorityExhausted => {
                assert_eq!((index, name), (23, Some("AuthorityExhausted")))
            }
            Take::CoverageFailed => assert_eq!((index, name), (24, Some("CoverageFailed"))),
        }
    }
    assert!(
        seen.iter().all(|used| *used),
        "every take slot is named by a variant"
    );
    let reverifies = [
        BirthRefusal::ImageTainted,
        BirthRefusal::ImageUnknown,
        BirthRefusal::ClosureStale,
        BirthRefusal::NoveltyBroken,
        BirthRefusal::AbsenceUnproven,
        BirthRefusal::EvidenceMismatch,
        BirthRefusal::BelowVoidFence,
        BirthRefusal::AttachHistoryBroken,
    ];
    assert_eq!(reverifies.len(), SealBootstrapCounts::REVERIFY_ARMS);
    let mut seen = [false; SealBootstrapCounts::REVERIFY_ARMS];
    for refusal in reverifies {
        let index = SealBootstrapCounts::reverify_index(refusal);
        assert!(
            index < SealBootstrapCounts::REVERIFY_ARMS,
            "{refusal:?} past its table"
        );
        assert!(!seen[index], "{refusal:?} collides on slot {index}");
        seen[index] = true;
        let name = SealBootstrapCounts::reverify_arm_name(index);
        match refusal {
            BirthRefusal::ImageTainted => assert_eq!((index, name), (0, Some("ImageTainted"))),
            BirthRefusal::ImageUnknown => assert_eq!((index, name), (1, Some("ImageUnknown"))),
            BirthRefusal::ClosureStale => assert_eq!((index, name), (2, Some("ClosureStale"))),
            BirthRefusal::NoveltyBroken => {
                assert_eq!((index, name), (3, Some("NoveltyBroken")))
            }
            BirthRefusal::AbsenceUnproven => {
                assert_eq!((index, name), (4, Some("AbsenceUnproven")))
            }
            BirthRefusal::EvidenceMismatch => {
                assert_eq!((index, name), (5, Some("EvidenceMismatch")))
            }
            BirthRefusal::BelowVoidFence => {
                assert_eq!((index, name), (6, Some("BelowVoidFence")))
            }
            BirthRefusal::AttachHistoryBroken => {
                assert_eq!((index, name), (7, Some("AttachHistoryBroken")))
            }
        }
    }
    assert!(
        seen.iter().all(|used| *used),
        "every re-verify slot is named by a variant"
    );
    assert_eq!(SealBootstrapCounts::take_arm_name(999), None);
    assert_eq!(SealBootstrapCounts::reverify_arm_name(999), None);
}

/// Bootstrap-arm diagnostics: a failed fresh-evidence take counts its own
/// refusal slot and nothing else. The seal outcome is unchanged
/// (bootstrap mismatch, nothing voided).
#[test]
fn seal_bootstrap_take_failure_counts_its_refusal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    struct FailingBirthSource(crate::attach::BirthObservationRefusal);

    impl BirthEvidenceSource for FailingBirthSource {
        fn take_birth_evidence(
            &mut self,
        ) -> Result<SessionBirthEvidence, crate::attach::BirthObservationRefusal> {
            Err(self.0)
        }
    }

    for refusal in [
        crate::attach::BirthObservationRefusal::RowUnreadable,
        crate::attach::BirthObservationRefusal::BindingMismatch,
    ] {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
        let bootstrap = scene.bootstrap(proof, 0);
        let frontier = scene.adapter.consumed_frontier();
        let audit = scene.audit();
        let cell = ScriptedFaultCell::steady(audit.fault_after);
        let mut failing = FailingBirthSource(refusal);
        let failure = scene
            .adapter
            .seal(
                &mut scene.model,
                &audit,
                &bootstrap,
                frontier,
                &mut failing,
                &cell,
            )
            .expect_err("failed take refuses");
        assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
        let counts = scene.adapter.seal_bootstrap_diagnosis();
        let index = SealBootstrapCounts::take_index(refusal);
        assert_eq!(counts.take_failed[index], 1, "{refusal:?} counts its slot");
        assert_eq!(counts.take_failed_total(), 1);
        assert_eq!(counts.reverify_failed_total(), 0);
        assert_eq!(counts.covers_failed, 0);
        assert_eq!(counts.pin_failed, 0);
        assert_eq!(counts.other_failed, 0);
    }
}

/// Bootstrap-arm diagnostics: a failed birth re-verification counts its
/// own refusal slot and nothing else. The seal outcome is
/// unchanged (bootstrap mismatch).
#[test]
fn seal_bootstrap_reverify_failure_counts_its_refusal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Evidence mismatch: fresh evidence names another image.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let foreign =
        SessionBirthEvidence::scripted((COOKIE + 9, EXEC), 0, 0, scene.closure_generation(), 1);
    let failure = scene
        .seal_explicit(&audit, &bootstrap, frontier, foreign)
        .expect_err("foreign evidence refuses");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    let counts = scene.adapter.seal_bootstrap_diagnosis();
    let index = SealBootstrapCounts::reverify_index(BirthRefusal::EvidenceMismatch);
    assert_eq!(counts.reverify_failed[index], 1);
    assert_eq!(counts.reverify_failed_total(), 1);
    assert_eq!(counts.take_failed_total(), 0);
    assert_eq!(counts.covers_failed, 0);
    assert_eq!(counts.pin_failed, 0);
    assert_eq!(counts.other_failed, 0);

    // Unknown image: the key attested but nothing ever sighted it.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene.seal(&bootstrap).expect_err("unsighted image refuses");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    let counts = scene.adapter.seal_bootstrap_diagnosis();
    let index = SealBootstrapCounts::reverify_index(BirthRefusal::ImageUnknown);
    assert_eq!(counts.reverify_failed[index], 1);
    assert_eq!(counts.reverify_failed_total(), 1);
    assert_eq!(counts.take_failed_total(), 0);
    assert_eq!(counts.covers_failed, 0);
    assert_eq!(counts.pin_failed, 0);
    assert_eq!(counts.other_failed, 0);
}

/// Bootstrap-arm diagnostics: the covers, pin and residual bootstrap arms
/// count their own buckets and nothing else. The seal outcomes
/// are unchanged (bootstrap mismatch throughout).
#[test]
fn seal_bootstrap_covers_pin_other_count_their_arms() {
    // Covers: claimed staged history sits at the birth cut, so the
    // birth would certify history it excludes.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, create, 0));
    let cut = scene.adapter.consumed_frontier().0;
    let birth = BootstrapReceipt::scripted(
        proof,
        BirthKind::AttachObserved,
        cut,
        scene.closure_generation(),
    );
    let failure = scene.seal(&birth).expect_err("uncovered history refuses");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    let counts = scene.adapter.seal_bootstrap_diagnosis();
    assert_eq!(counts.covers_failed, 1);
    assert_eq!(counts.take_failed_total(), 0);
    assert_eq!(counts.reverify_failed_total(), 0);
    assert_eq!(counts.pin_failed, 0);
    assert_eq!(counts.other_failed, 0);

    // Pin: a moved birth for the same key-era refuses on the pin
    // alone (another image's record lands first, so both cuts
    // verify as exec-novel).
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let anchor = begin_bytes(1, 1, create, 0);
    let mut foreign = ordinary_for(&anchor, 0);
    foreign.slot = 99;
    foreign.image = ImageIdentity {
        task_cookie: COOKIE + 3,
        exec_id: EXEC,
    };
    foreign.target_function = function_id("C_GetInfo");
    scene.ingest_ordinary(foreign);
    scene.ingest(&begin_bytes(1, 1, create, 0));
    let first = scene.bootstrap(proof, 0);
    scene.seal(&first).expect("first seal pins the birth");
    let moved = scene.bootstrap(proof, 1);
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &audit,
            &moved,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&moved),
        )
        .expect_err("moved birth refuses");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
    let counts = scene.adapter.seal_bootstrap_diagnosis();
    assert_eq!(counts.pin_failed, 1);
    assert_eq!(counts.take_failed_total(), 0);
    assert_eq!(counts.reverify_failed_total(), 0);
    assert_eq!(counts.covers_failed, 0);
    assert_eq!(counts.other_failed, 0);

    // Other (era): the proof carries a non-live era.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let era_proof = JournalDomainProof {
        key: proof.key,
        era: proof.era + 1,
    };
    let receipt = BootstrapReceipt::scripted(
        era_proof,
        BirthKind::ExecMarker,
        0,
        scene.closure_generation(),
    );
    let failure = scene.seal(&receipt).expect_err("wrong era refuses");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    let counts = scene.adapter.seal_bootstrap_diagnosis();
    assert_eq!(counts.other_failed, 1);
    assert_eq!(counts.take_failed_total(), 0);
    assert_eq!(counts.reverify_failed_total(), 0);
    assert_eq!(counts.covers_failed, 0);
    assert_eq!(counts.pin_failed, 0);

    // Other (missing key): no key attested for the proof.
    let mut scene = Scene::new(image_default());
    let missing = JournalDomainKey {
        domain_tag: 9999,
        caller: 9999,
        cookie: COOKIE + 9,
        exec: EXEC + 9,
        router: 9999,
        incarnation: 0,
    };
    let receipt = BootstrapReceipt::scripted(
        JournalDomainProof {
            key: missing,
            era: 0,
        },
        BirthKind::AttachObserved,
        0,
        scene.closure_generation(),
    );
    let failure = scene.seal(&receipt).expect_err("missing key refuses");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    let counts = scene.adapter.seal_bootstrap_diagnosis();
    assert_eq!(counts.other_failed, 1);
    assert_eq!(counts.take_failed_total(), 0);
    assert_eq!(counts.reverify_failed_total(), 0);
    assert_eq!(counts.covers_failed, 0);
    assert_eq!(counts.pin_failed, 0);

    // Other (cut above frontier): the birth cut runs past the
    // seal frontier (one sighting, no staged history).
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let anchor = begin_bytes(1, 1, create, 0);
    let mut seen = ordinary_for(&anchor, 0);
    seen.slot = 99;
    scene.ingest_ordinary(seen);
    let receipt = BootstrapReceipt::scripted(
        proof,
        BirthKind::AttachObserved,
        99,
        scene.closure_generation(),
    );
    let failure = scene.seal(&receipt).expect_err("cut past frontier refuses");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    let counts = scene.adapter.seal_bootstrap_diagnosis();
    assert_eq!(counts.other_failed, 1);
    assert_eq!(counts.take_failed_total(), 0);
    assert_eq!(counts.reverify_failed_total(), 0);
    assert_eq!(counts.covers_failed, 0);
    assert_eq!(counts.pin_failed, 0);
}

/// Seal-stage diagnostics: every gate counts its own bucket.
/// Unit coverage for the counter method (all 21 gates); the
/// production-path tests below pin counting through real seals.
#[test]
fn seal_stage_note_covers_every_gate() {
    let mut scene = Scene::new(image_default());
    for gate in [
        SealStageGate::DomainTainted,
        SealStageGate::ImageTainted,
        SealStageGate::DrainMismatch,
        SealStageGate::DomainEnded,
        SealStageGate::ClosureStale,
        SealStageGate::FrontierRegression,
        SealStageGate::BelowFence,
        SealStageGate::UnboundStaging,
        SealStageGate::AttributionPending,
        SealStageGate::ClaimUnmatched,
        SealStageGate::FreshBirthNoHistory,
        SealStageGate::FloorsPastFrontier,
        SealStageGate::AbandonReturnPending,
        SealStageGate::RefusedReturnPending,
        SealStageGate::H3Pending,
        SealStageGate::ModelRefused,
        SealStageGate::Success,
        SealStageGate::Stopped,
        SealStageGate::AdapterInvalidated,
        SealStageGate::ResourceUnavailable,
        SealStageGate::CutExhausted,
    ] {
        scene.adapter.note_seal_stage(gate);
    }
    let counts = scene.adapter.seal_stage_diagnosis();
    assert_eq!(counts.domain_tainted, 1, "domain_tainted counts");
    assert_eq!(counts.image_tainted, 1, "image_tainted counts");
    assert_eq!(counts.drain_mismatch, 1, "drain_mismatch counts");
    assert_eq!(counts.domain_ended, 1, "domain_ended counts");
    assert_eq!(counts.closure_stale, 1, "closure_stale counts");
    assert_eq!(counts.frontier_regression, 1, "frontier_regression counts");
    assert_eq!(counts.below_fence, 1, "below_fence counts");
    assert_eq!(counts.unbound_staging, 1, "unbound_staging counts");
    assert_eq!(counts.attribution_pending, 1, "attribution_pending counts");
    assert_eq!(counts.claim_unmatched, 1, "claim_unmatched counts");
    assert_eq!(
        counts.fresh_birth_no_history, 1,
        "fresh_birth_no_history counts"
    );
    assert_eq!(
        counts.floors_past_frontier, 1,
        "floors_past_frontier counts"
    );
    assert_eq!(
        counts.abandon_return_pending, 1,
        "abandon_return_pending counts"
    );
    assert_eq!(
        counts.refused_return_pending, 1,
        "refused_return_pending counts"
    );
    assert_eq!(counts.h3_pending, 1, "h3_pending counts");
    assert_eq!(counts.model_refused, 1, "model_refused counts");
    assert_eq!(counts.success, 1, "success counts");
    assert_eq!(counts.stopped, 1, "stopped counts");
    assert_eq!(counts.adapter_invalidated, 1, "adapter_invalidated counts");
    assert_eq!(
        counts.resource_unavailable, 1,
        "resource_unavailable counts"
    );
    assert_eq!(counts.cut_exhausted, 1, "cut_exhausted counts");
}

/// Seal-stage diagnostics through real seals: a refused key
/// counts domain_tainted, a clean seal counts success, and the
/// staging gauges report current open/refused/claims. Seal
/// outcomes are unchanged.
#[test]
fn seal_stage_tainted_and_success_count_through_seals() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let create = function_id("C_CreateObject");
    // Success: clean history seals.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("clean history seals");
    let counts = scene.adapter.seal_stage_diagnosis();
    assert_eq!(counts.success, 1, "clean seal counts success");
    assert_eq!(counts.domain_tainted, 0);
    // DomainTainted: the same key refused counts its gate.
    scene
        .adapter
        .keys
        .edit()
        .get_mut(&proof.key)
        .expect("key held")
        .refused = true;
    let failure = scene.seal(&bootstrap).expect_err("refused key refuses");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    let counts = scene.adapter.seal_stage_diagnosis();
    assert_eq!(counts.success, 1, "success stays");
    assert_eq!(counts.domain_tainted, 1, "refused key counts tainted");
    // Gauges: open/refused/claims reflect retained staging.
    assert_eq!(
        counts.open_staged,
        scene.adapter.open.len() as u64,
        "open gauge matches"
    );
    assert_eq!(
        counts.refused_staged,
        scene.adapter.refused.len() as u64,
        "refused gauge matches"
    );
    assert_eq!(
        counts.claims_held, scene.adapter.claim_counts as u64,
        "claims gauge matches"
    );
}

/// Seal-stage counter profile: exactly `gate` counted once, every
/// other gate zero (gauges excluded: they report live staging).
/// A deleted note site fails here; a double-count fails here too.
fn assert_stage_profile(counts: &SealStageCounts, gate: SealStageGate) {
    let profile = [
        (SealStageGate::DomainTainted, counts.domain_tainted),
        (SealStageGate::ImageTainted, counts.image_tainted),
        (SealStageGate::DrainMismatch, counts.drain_mismatch),
        (SealStageGate::DomainEnded, counts.domain_ended),
        (SealStageGate::ClosureStale, counts.closure_stale),
        (
            SealStageGate::FrontierRegression,
            counts.frontier_regression,
        ),
        (SealStageGate::BelowFence, counts.below_fence),
        (SealStageGate::UnboundStaging, counts.unbound_staging),
        (
            SealStageGate::AttributionPending,
            counts.attribution_pending,
        ),
        (SealStageGate::ClaimUnmatched, counts.claim_unmatched),
        (
            SealStageGate::FreshBirthNoHistory,
            counts.fresh_birth_no_history,
        ),
        (
            SealStageGate::FloorsPastFrontier,
            counts.floors_past_frontier,
        ),
        (
            SealStageGate::AbandonReturnPending,
            counts.abandon_return_pending,
        ),
        (
            SealStageGate::RefusedReturnPending,
            counts.refused_return_pending,
        ),
        (SealStageGate::H3Pending, counts.h3_pending),
        (SealStageGate::ModelRefused, counts.model_refused),
        (SealStageGate::Success, counts.success),
        (SealStageGate::Stopped, counts.stopped),
        (
            SealStageGate::AdapterInvalidated,
            counts.adapter_invalidated,
        ),
        (
            SealStageGate::ResourceUnavailable,
            counts.resource_unavailable,
        ),
        (SealStageGate::CutExhausted, counts.cut_exhausted),
    ];
    for (candidate, count) in profile {
        assert_eq!(count, u64::from(candidate == gate), "{candidate:?} profile");
    }
}

/// Seal-stage diagnostics through a real seal: unknown staged
/// entries barrier the seal, which waits `UnboundStaging` and
/// counts exactly that gate. No awaited terminal exists under
/// unbound staging, so the frame keeps retrying (the void sheds
/// the barrier).
#[test]
fn seal_stage_unbound_staging_counts_through_seal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    let strange = begin_bytes_image(2, 1, create, 0, (COOKIE + 9, EXEC));
    scene.ingest(&strange);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let blocked = scene
        .seal(&bootstrap)
        .expect_err("unknown staged entries barrier");
    assert_eq!(blocked.gap, JournalGap::BoundNotReady);
    assert_eq!(
        scene.adapter.last_seal_wait(),
        SealWait::UnboundStaging,
        "the wait names its gate"
    );
    assert!(
        !scene
            .adapter
            .awaits_future_terminal(&bootstrap, scene.adapter.consumed_frontier()),
        "no terminal waits past unbound staging"
    );
    assert_stage_profile(
        &scene.adapter.seal_stage_diagnosis(),
        SealStageGate::UnboundStaging,
    );
}

/// Seal-stage diagnostics through real seals: an unclaimed staged
/// call waits `AttributionPending` and counts exactly that gate;
/// its admission then lets the same seal convert (the healthy
/// twin), counting success. The unclaimed call is itself an
/// awaited terminal, so this shape advanced as future input even
/// before the wait-half change (which the abandon/floors frame
/// seam tests pin with no terminal waiting). No frame seam test
/// stages this wait: the frame fixture admits and claims every
/// staged call, so unclaimed shaping stays at this layer.
#[test]
fn seal_stage_attribution_pending_counts_through_seal() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, create, 0));
    scene.ingest(&begin_bytes(1, 2, create, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    let blocked = scene
        .seal(&bootstrap)
        .expect_err("unclaimed staged call waits");
    assert_eq!(blocked.gap, JournalGap::BoundNotReady);
    assert_eq!(
        scene.adapter.last_seal_wait(),
        SealWait::AttributionPending,
        "the wait names its gate"
    );
    assert!(
        scene
            .adapter
            .awaits_future_terminal(&bootstrap, scene.adapter.consumed_frontier()),
        "the unclaimed call is itself the awaited terminal"
    );
    assert_stage_profile(
        &scene.adapter.seal_stage_diagnosis(),
        SealStageGate::AttributionPending,
    );
    scene.attest();
    scene.seal(&bootstrap).expect("claimed calls seal");
    assert_stage_profile_after(
        &scene.adapter.seal_stage_diagnosis(),
        &[
            (SealStageGate::AttributionPending, 1),
            (SealStageGate::Success, 1),
        ],
    );
}

/// Seal-stage diagnostics through a real seal: a resumption that
/// names the void fence with no new staged history waits
/// `FreshBirthNoHistory` and counts exactly that gate; genuinely
/// new history above the fence recovers (the healthy twin).
#[test]
fn seal_stage_fresh_birth_no_history_counts_through_seal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        scene.closure_generation(),
    );
    scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    let fence = scene.adapter.consumed_through;
    let mut pad = ordinary_for(&begin, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let resume = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let waiting = scene
        .seal_at(&resume, 8)
        .expect_err("empty resumption waits for history");
    assert_eq!(waiting.gap, JournalGap::BoundNotReady);
    assert_eq!(
        scene.adapter.last_seal_wait(),
        SealWait::FreshBirthNoHistory,
        "the wait names its gate"
    );
    // The voiding seal above counted no stage gate (audit voids
    // stay in void telemetry), so the profile holds exactly.
    assert_stage_profile(
        &scene.adapter.seal_stage_diagnosis(),
        SealStageGate::FreshBirthNoHistory,
    );
    // Genuinely new staged history above the fence recovers. The
    // void cleared admission claims: re-attest for the new history.
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.seal_at(&resume, 8).expect("new history recovers");
    assert_stage_profile_after(
        &scene.adapter.seal_stage_diagnosis(),
        &[
            (SealStageGate::FreshBirthNoHistory, 1),
            (SealStageGate::Success, 1),
        ],
    );
}

/// Seal-stage diagnostics through real seals: the first seal pins
/// the birth, a repeat at the unchanged frontier waits
/// `FloorsPastFrontier` (never succeeding vacuously) and counts
/// exactly that gate, and new history re-seals under the same
/// pinned birth (the healthy twin).
#[test]
fn seal_stage_floors_past_frontier_counts_through_seal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal passes");
    let counts = scene.adapter.seal_stage_diagnosis();
    assert_eq!(counts.success, 1, "first seal counts success");
    let repeat = scene.seal(&bootstrap).expect_err("repeat waits");
    assert_eq!(repeat.gap, JournalGap::BoundNotReady);
    assert_eq!(
        scene.adapter.last_seal_wait(),
        SealWait::FloorsPastFrontier,
        "the wait names its gate"
    );
    assert!(
        !scene
            .adapter
            .awaits_future_terminal(&bootstrap, scene.adapter.consumed_frontier()),
        "no terminal waits past converted history"
    );
    assert_stage_profile_after(
        &scene.adapter.seal_stage_diagnosis(),
        &[
            (SealStageGate::Success, 1),
            (SealStageGate::FloorsPastFrontier, 1),
        ],
    );
    scene.ingest(&begin_bytes(1, 2, create, 0));
    scene.seal(&bootstrap).expect("new history re-seals");
}

/// Seal-stage counter profile over several seals: exactly the
/// named gates counted, every other gate zero.
fn assert_stage_profile_after(counts: &SealStageCounts, expected: &[(SealStageGate, u64)]) {
    let profile = [
        (SealStageGate::DomainTainted, counts.domain_tainted),
        (SealStageGate::ImageTainted, counts.image_tainted),
        (SealStageGate::DrainMismatch, counts.drain_mismatch),
        (SealStageGate::DomainEnded, counts.domain_ended),
        (SealStageGate::ClosureStale, counts.closure_stale),
        (
            SealStageGate::FrontierRegression,
            counts.frontier_regression,
        ),
        (SealStageGate::BelowFence, counts.below_fence),
        (SealStageGate::UnboundStaging, counts.unbound_staging),
        (
            SealStageGate::AttributionPending,
            counts.attribution_pending,
        ),
        (SealStageGate::ClaimUnmatched, counts.claim_unmatched),
        (
            SealStageGate::FreshBirthNoHistory,
            counts.fresh_birth_no_history,
        ),
        (
            SealStageGate::FloorsPastFrontier,
            counts.floors_past_frontier,
        ),
        (
            SealStageGate::AbandonReturnPending,
            counts.abandon_return_pending,
        ),
        (
            SealStageGate::RefusedReturnPending,
            counts.refused_return_pending,
        ),
        (SealStageGate::H3Pending, counts.h3_pending),
        (SealStageGate::ModelRefused, counts.model_refused),
        (SealStageGate::Success, counts.success),
        (SealStageGate::Stopped, counts.stopped),
        (
            SealStageGate::AdapterInvalidated,
            counts.adapter_invalidated,
        ),
        (
            SealStageGate::ResourceUnavailable,
            counts.resource_unavailable,
        ),
        (SealStageGate::CutExhausted, counts.cut_exhausted),
    ];
    for (candidate, count) in profile {
        let want = expected
            .iter()
            .find(|(gate, _)| *gate == candidate)
            .map(|(_, count)| *count)
            .unwrap_or(0);
        assert_eq!(count, want, "{candidate:?} profile");
    }
}

/// Seal-stage diagnostics through a real seal: a bounded
/// abandonment without its corroborating return waits
/// `AbandonReturnPending` and counts exactly that gate; staged
/// inputs are kept for the later corroborated seal.
#[test]
fn seal_stage_abandon_return_pending_counts_through_seal() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    // A pending return never corroborates.
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&begin, rv_pending())),
        JournalDisposition::OrdinaryCounted
    );
    scene.ingest(&abandon_bytes(
        1,
        1,
        JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
        (COOKIE, EXEC),
    ));
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("uncorroborated bound waits");
    assert_eq!(failure.gap, JournalGap::BoundNotReady);
    assert_eq!(
        scene.adapter.last_seal_wait(),
        SealWait::AbandonReturnPending,
        "the wait names its gate"
    );
    assert!(
        !scene
            .adapter
            .awaits_future_terminal(&bootstrap, scene.adapter.consumed_frontier()),
        "the corroborating return is input, not a terminal"
    );
    assert_stage_profile(
        &scene.adapter.seal_stage_diagnosis(),
        SealStageGate::AbandonReturnPending,
    );
}

/// Seal-stage diagnostics through a real seal: a refused begin
/// whose bound lacks its corroborating return waits
/// `RefusedReturnPending` and counts exactly that gate. No
/// terminal waits here, so the frame advances this wait purely
/// on its wait half. No frame seam test stages this wait:
/// refused begins need capacity overflow (policy: 4,096 open
/// calls), unreachable in the frame fixture.
#[test]
fn seal_stage_refused_return_pending_counts_through_seal() {
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 1,
            thread_floors: 8,
            refused_begins: 8,
            domain_keys: 4,
            image_sightings: 8,
        },
    );
    let proof = scene.attest();
    scene.attest_session_function(0x1111_1111_1111_1111, "C_CreateObject");
    let create = function_id("C_CreateObject");
    let mut first = begin_bytes(1, 1, create, 0);
    put_u64(&mut first, 80, 0x1111_1111_1111_1111);
    scene.ingest(&first);
    let second = begin_bytes(1, 2, create, 0);
    assert_eq!(
        scene.ingest(&second),
        JournalDisposition::BeginRefusedCapacity
    );
    // A foreign return never corroborates this invocation.
    let mut foreign = ordinary_for(&second, 0);
    foreign.image.exec_id ^= 0x0F0F_0F0F_0F0F_0F0F;
    assert_eq!(
        scene.ingest_ordinary(foreign),
        JournalDisposition::OrdinaryCounted
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let unready = scene
        .seal(&bootstrap)
        .expect_err("foreign witness leaves the bound unready");
    assert_eq!(unready.gap, JournalGap::BoundNotReady);
    assert_eq!(
        scene.adapter.last_seal_wait(),
        SealWait::RefusedReturnPending,
        "the wait names its gate"
    );
    assert!(
        !scene
            .adapter
            .awaits_future_terminal(&bootstrap, scene.adapter.consumed_frontier()),
        "a refused bound is input, not a terminal"
    );
    assert_stage_profile(
        &scene.adapter.seal_stage_diagnosis(),
        SealStageGate::RefusedReturnPending,
    );
}

/// Seal-stage diagnostics through real seals: a stopped adapter
/// never seals (counts `Stopped`), and an invalidated adapter
/// refuses (counts `AdapterInvalidated`).
#[test]
fn seal_stage_stopped_and_invalidated_count_through_seals() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let create = function_id("C_CreateObject");
    // Stopped: a healthy seal first (pairing its claims), then
    // the adapter stops and every later seal refuses. The
    // refusing seals go through `seal_explicit` with a
    // pre-stop audit: pairing new claims on a stopped adapter
    // refuses before any seal runs.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("healthy history seals");
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let fresh = SessionBirthEvidence::scripted_for_receipt(&bootstrap);
    scene.adapter.stop(&mut scene.model);
    let retry = scene
        .seal_explicit(&audit, &bootstrap, frontier, fresh)
        .expect_err("stopped adapter never seals");
    assert_eq!(retry.gap, JournalGap::Stopped);
    assert_stage_profile_after(
        &scene.adapter.seal_stage_diagnosis(),
        &[(SealStageGate::Success, 1), (SealStageGate::Stopped, 1)],
    );
    // Invalidated: a healthy seal first, then the adapter
    // invalidates and every later seal refuses.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("healthy history seals");
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let fresh = SessionBirthEvidence::scripted_for_receipt(&bootstrap);
    scene.adapter.invalidated = true;
    let refused = scene
        .seal_explicit(&audit, &bootstrap, frontier, fresh)
        .expect_err("invalidated adapter refuses");
    assert_eq!(refused.gap, JournalGap::AdapterInvalidated);
    assert_stage_profile_after(
        &scene.adapter.seal_stage_diagnosis(),
        &[
            (SealStageGate::Success, 1),
            (SealStageGate::AdapterInvalidated, 1),
        ],
    );
}

/// Seal-stage diagnostics through a real seal: a frontier past
/// the consumed history refuses `FrontierRegression` at the
/// wrapper and counts exactly that gate.
#[test]
fn seal_stage_frontier_regression_counts_through_seal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let fresh = SessionBirthEvidence::scripted_for_receipt(&bootstrap);
    let beyond = ConsumptionOrdinal(frontier.0 + 10);
    let refused = scene
        .seal_explicit(&audit, &bootstrap, beyond, fresh)
        .expect_err("frontier past consumed history refuses");
    assert_eq!(refused.gap, JournalGap::FrontierRegression);
    assert_stage_profile(
        &scene.adapter.seal_stage_diagnosis(),
        SealStageGate::FrontierRegression,
    );
}

/// Seal-stage diagnostics through a real seal: a foreign drain
/// presented first refuses `DrainMismatch` and counts exactly
/// that gate, consuming nothing.
#[test]
fn seal_stage_drain_mismatch_counts_through_seal() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let fault = ScriptedFaultCell::steady(7);
    let bootstrap = scene.bootstrap(proof, 0);
    // FOREIGN FIRST with no setup at all: EVENTS 9 presented before
    // any grant mints refuses and consumes nothing.
    let foreign = begin_bytes(1, 2, create, 0);
    let mut drain = crate::events::EventDrain::over_test_domain(
        crate::events::ScriptedRecords::records(vec![foreign.to_vec()], 1),
        9,
    );
    let refused = scene
        .adapter
        .collect_from_drain(&mut drain, &scene.descriptors, None, &fault, 0);
    assert_eq!((refused.ingested, refused.ordinary), (0, 0));
    let mut source = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(0));
    let audit = JournalAuditReceipt::collect(&refused, &mut source, scene.closure_generation());
    let frontier = scene.adapter.consumed_frontier();
    let fresh = SessionBirthEvidence::scripted_for_receipt(&bootstrap);
    let failure = scene
        .seal_explicit(&audit, &bootstrap, frontier, fresh)
        .expect_err("first-presented foreign drain refuses");
    assert_eq!(failure.gap, JournalGap::DrainMismatch);
    assert_stage_profile(
        &scene.adapter.seal_stage_diagnosis(),
        SealStageGate::DrainMismatch,
    );
}

/// Seal-stage diagnostics through real seals: a forged return on
/// a call's own entry-time identity (the session is enrichment,
/// not identity) ends the seal named (`ClaimUnmatched`, tainting
/// the image) and counts its gate; the next seal then refuses on
/// the tainted image, counting `ImageTainted`.
#[test]
fn seal_stage_claim_unmatched_and_image_tainted_count_through_seals() {
    let (mut scene, proof) =
        begin_only_claim_scene("C_SignInit", |_, _| {}, |event| event.session ^= 1);
    let bootstrap = scene.bootstrap(proof, 0);
    let ended = scene
        .seal(&bootstrap)
        .expect_err("a forged return ends the seal named");
    assert_eq!(ended.gap, JournalGap::ClaimUnmatched);
    assert_stage_profile(
        &scene.adapter.seal_stage_diagnosis(),
        SealStageGate::ClaimUnmatched,
    );
    let refused = scene
        .seal(&bootstrap)
        .expect_err("the tainted image refuses the next seal");
    assert_eq!(refused.gap, JournalGap::ImageTainted);
    assert_stage_profile_after(
        &scene.adapter.seal_stage_diagnosis(),
        &[
            (SealStageGate::ClaimUnmatched, 1),
            (SealStageGate::ImageTainted, 1),
        ],
    );
}

/// Seal-stage diagnostics through real seals: a model capacity
/// refusal on the conversion path fails the seal closed as
/// `ModelRefused` and counts its gate after the earlier success.
#[test]
fn seal_stage_model_refused_counts_through_seal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    // Shrink ONLY the model: the journal stages every begin, the
    // model holds two pending calls.
    scene.model = ObjectSemantics::with_limits(crate::semantics_objects::ObjectLimits {
        pending_calls: 2,
        ..crate::semantics_objects::ObjectLimits::policy()
    });
    let proof = scene.attest_calls(4);
    let create = function_id("C_CreateObject");
    // One creation settles first: its live view is what the later
    // refusal retires.
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 40));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("creation seals");
    // Three opens convert into two model slots: the third begin
    // refuses capacity on the conversion path.
    scene.ingest(&begin_bytes(1, 2, create, 0));
    scene.ingest(&begin_bytes(1, 3, create, 0));
    scene.ingest(&begin_bytes(1, 4, create, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("model capacity refuses the seal");
    assert_eq!(failure.gap, JournalGap::ModelRefused);
    assert_stage_profile_after(
        &scene.adapter.seal_stage_diagnosis(),
        &[
            (SealStageGate::Success, 1),
            (SealStageGate::ModelRefused, 1),
        ],
    );
}

/// Seal-stage diagnostics through real seals: a receipt cut below
/// the void fence refuses `BootstrapMismatch` through the fence
/// arm and counts the `BelowFence` gate (the voiding seal itself
/// counts no stage gate: audit voids stay in void telemetry).
#[test]
fn seal_stage_below_fence_counts_through_seal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let y_proof = scene.attest();
    let create = function_id("C_CreateObject");
    let y_begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&y_begin);
    scene.ingest(&end_bytes(&y_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
    assert_eq!(scene.adapter.consumed_through, 3);
    let y_bootstrap = scene.bootstrap(y_proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    let failure = scene
        .seal_explicit(
            &loss,
            &y_bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&y_bootstrap),
        )
        .expect_err("H3 loss voids");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    let x_begin = begin_bytes_image(2, 1, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest(&x_begin);
    let x_end = end_bytes(&x_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60);
    assert_eq!(scene.ingest(&x_end), JournalDisposition::EndStaged);
    let mut x_fixture = AttestationFixture::new(x_image);
    let x_proof = scene.admit_other_end(&mut x_fixture, "C_CreateObject", &x_end);
    let scripted = BootstrapReceipt::scripted(
        x_proof,
        BirthKind::ExecMarker,
        0,
        scene.closure_generation(),
    );
    let audit = scene.audit();
    let frontier = scene.adapter.consumed_frontier();
    let refused = scene
        .seal_explicit(
            &audit,
            &scripted,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&scripted),
        )
        .expect_err("seal below the fence refuses");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
    assert_stage_profile(
        &scene.adapter.seal_stage_diagnosis(),
        SealStageGate::BelowFence,
    );
}

/// Seal-stage diagnostics through real seals: a receipt from a
/// retired closure generation refuses `ClosureStale` and counts
/// its gate after the earlier success.
#[test]
fn seal_stage_closure_stale_counts_through_seal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Healthy history seals under the observed sealing generation.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("observed-closure seal passes");
    // A later sealing advances the closure, retiring old audits
    // and old receipts alike.
    let aux = AttestationFixture::new(image_default());
    let advanced = aux.attachment().generation();
    assert!(
        scene
            .adapter
            .install_closure_grant(&SessionClosureGrant::observe(aux.attachment()))
    );
    let frontier = scene.adapter.consumed_frontier();
    let fresh_audit = JournalAuditReceipt::scripted(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through),
        advanced,
    );
    let refused = scene
        .seal_explicit(
            &fresh_audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("stale receipt refuses");
    assert_eq!(refused.gap, JournalGap::ClosureStale);
    assert_stage_profile_after(
        &scene.adapter.seal_stage_diagnosis(),
        &[
            (SealStageGate::Success, 1),
            (SealStageGate::ClosureStale, 1),
        ],
    );
}

/// Seal-stage diagnostics through real seals: an ambiguous
/// `C_Finalize` ends its era without proving completion, so the
/// later seal refuses `DomainEnded` and counts its gate after the
/// earlier success.
#[test]
fn seal_stage_domain_ended_counts_through_seal() {
    let (scene, _, later) = finalize_then_later_seal(pkcs11_types::CkRv::GENERAL_ERROR.0);
    let failure = later.expect_err("an ambiguous Finalize is no completed history");
    assert_eq!(failure.gap, JournalGap::DomainEnded);
    assert_stage_profile_after(
        &scene.adapter.seal_stage_diagnosis(),
        &[(SealStageGate::Success, 1), (SealStageGate::DomainEnded, 1)],
    );
}

/// A failed fresh-evidence take reports its refusal on the
/// seal failure: the gap stays bootstrap mismatch (the pinned
/// contract), while the refusal routes delivery (transient takes
/// retry with staging intact, permanent take facts keep the
/// prompt fallback).
#[test]
fn seal_failed_take_reports_its_refusal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    struct FailingBirthSource(crate::attach::BirthObservationRefusal);

    impl BirthEvidenceSource for FailingBirthSource {
        fn take_birth_evidence(
            &mut self,
        ) -> Result<SessionBirthEvidence, crate::attach::BirthObservationRefusal> {
            Err(self.0)
        }
    }

    for refusal in [
        crate::attach::BirthObservationRefusal::CurrentPartition,
        crate::attach::BirthObservationRefusal::MarkerNotReady,
    ] {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
        let bootstrap = scene.bootstrap(proof, 0);
        let frontier = scene.adapter.consumed_frontier();
        let audit = scene.audit();
        let cell = ScriptedFaultCell::steady(audit.fault_after);
        let mut failing = FailingBirthSource(refusal);
        let failure = scene
            .adapter
            .seal(
                &mut scene.model,
                &audit,
                &bootstrap,
                frontier,
                &mut failing,
                &cell,
            )
            .expect_err("failed take refuses");
        assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
        assert_eq!(
            failure.take_failed,
            Some(refusal),
            "a failed take reports its refusal"
        );
    }
}

/// Delivery disposition retries a contention-failed take and
/// keeps every other failure on its gap's disposition: a
/// permanent take fact (an unreadable row, a poisoned marker,
/// lost custody) keeps the prompt fallback.
#[test]
fn seal_failure_delivery_disposition_retries_partition_take() {
    use crate::attach::BirthObservationRefusal as Refusal;
    use crate::semantics_key_use::SealFailureDisposition;
    fn failure(
        gap: JournalGap,
        take_failed: Option<crate::attach::BirthObservationRefusal>,
    ) -> SealFailure {
        SealFailure {
            scope: SealFailureScope::Unqualified,
            gap,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: None,
            take_failed,
        }
    }
    assert_eq!(
        failure(
            JournalGap::BootstrapMismatch,
            Some(Refusal::CurrentPartition)
        )
        .delivery_disposition(),
        SealFailureDisposition::Retry,
    );
    for refusal in [
        Refusal::RowUnreadable,
        Refusal::MarkerNotReady,
        Refusal::CustodyLost,
        Refusal::Stopped,
        Refusal::AuthorityExhausted,
        Refusal::CoverageFailed,
    ] {
        assert_eq!(
            failure(JournalGap::BootstrapMismatch, Some(refusal)).delivery_disposition(),
            SealFailureDisposition::Fallback,
            "{refusal:?} keeps the prompt fallback"
        );
    }
    assert_eq!(
        failure(JournalGap::BootstrapMismatch, None).delivery_disposition(),
        SealFailureDisposition::Fallback,
    );
    assert_eq!(
        failure(JournalGap::H3Loss, None).delivery_disposition(),
        SealFailureDisposition::HistoryLoss,
    );
}

/// Delivery disposition keeps the prompt fallback for a take
/// that failed on a definitively stale retained witness: the
/// seal reuses the same witness every retry, so the mismatch
/// can never heal by retrying. Only contention/deadline takes
/// retry; the gap stays bootstrap mismatch either way.
#[test]
fn seal_failure_delivery_disposition_falls_back_stale_witness() {
    use crate::attach::BirthObservationRefusal as Refusal;
    use crate::semantics_key_use::SealFailureDisposition;
    fn failure(
        gap: JournalGap,
        take_failed: Option<crate::attach::BirthObservationRefusal>,
    ) -> SealFailure {
        SealFailure {
            scope: SealFailureScope::Unqualified,
            gap,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: None,
            take_failed,
        }
    }
    assert_eq!(
        failure(
            JournalGap::BootstrapMismatch,
            Some(Refusal::RetainedWitnessMismatch)
        )
        .delivery_disposition(),
        SealFailureDisposition::Fallback,
        "a stale retained witness keeps the prompt fallback"
    );
    assert_eq!(
        failure(
            JournalGap::BootstrapMismatch,
            Some(Refusal::CurrentPartition)
        )
        .delivery_disposition(),
        SealFailureDisposition::Retry,
        "a contended take still retries"
    );
}

/// Delivery disposition routes the take sub-causes: contention,
/// deadline and live races retry with staging intact, while a
/// witness whose truth broke keeps the prompt fallback (only a
/// fresh birth can attribute again).
#[test]
fn seal_failure_delivery_disposition_routes_take_subcauses() {
    use crate::attach::BirthObservationRefusal as Refusal;
    use crate::semantics_key_use::SealFailureDisposition;
    fn failure(
        gap: JournalGap,
        take_failed: Option<crate::attach::BirthObservationRefusal>,
    ) -> SealFailure {
        SealFailure {
            scope: SealFailureScope::Unqualified,
            gap,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: None,
            take_failed,
        }
    }
    for refusal in [
        Refusal::EpochDrift,
        Refusal::TakeDeadline,
        Refusal::SessionBorrowed,
    ] {
        assert_eq!(
            failure(JournalGap::BootstrapMismatch, Some(refusal)).delivery_disposition(),
            SealFailureDisposition::Retry,
            "{refusal:?} retries with staging intact"
        );
    }
    for refusal in [Refusal::CaptureDrift, Refusal::WitnessStale] {
        assert_eq!(
            failure(JournalGap::BootstrapMismatch, Some(refusal)).delivery_disposition(),
            SealFailureDisposition::Fallback,
            "{refusal:?} keeps the prompt fallback"
        );
    }
}

#[test]
fn object_journal_seal_rechecks_fresh_birth_evidence() {
    // C1: the seal re-verifies FRESH Session birth evidence, not just
    // the attest-time grant. Native truth that moved between
    // attestation and seal (dirtied marker, tripped latch, lost
    // custody, rebound image, generation moved past the closure)
    // refuses the seal even though the grant attested.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    fn sealed_scene() -> (Scene, BootstrapReceipt) {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
        let grant = SessionBirthGrant::scripted(
            proof,
            BirthKind::ExecMarker,
            0,
            scene.closure_generation(),
        );
        let birth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("grant attests");
        (scene, birth)
    }
    use p11scope_ebpf_common::journal_marker::{MARKER_DIRTY, MARKER_UNPUBLISHED, ready_word};
    let image = (COOKIE, EXEC);
    let ready = ready_word(EXEC);
    // Fresh evidence matching the grant seals.
    let (mut scene, birth) = sealed_scene();
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let fresh = SessionBirthEvidence::scripted(image, ready, 0, scene.closure_generation(), 1);
    scene
        .seal_explicit(&audit, &birth, frontier, fresh)
        .expect("fresh evidence seals");
    // Each post-attestation corruption refuses the seal (each
    // scene seals under its own closure, so the fresh words are
    // built against that scene's generation).
    for corrupt in 0..6 {
        let (mut scene, birth) = sealed_scene();
        let closure = scene.closure_generation();
        let fresh = match corrupt {
            0 => SessionBirthEvidence::scripted(image, MARKER_DIRTY, 0, closure, 1),
            1 => SessionBirthEvidence::scripted(image, ready, 1, closure, 1),
            2 => SessionBirthEvidence::scripted(image, ready, 0, closure, 0),
            3 => SessionBirthEvidence::scripted((COOKIE + 1, EXEC), ready, 0, closure, 1),
            4 => SessionBirthEvidence::scripted(image, MARKER_UNPUBLISHED, 0, closure, 1),
            _ => SessionBirthEvidence::scripted(image, ready, 0, closure.wrapping_add(1), 1),
        };
        let frontier = scene.adapter.consumed_frontier();
        let audit = scene.audit();
        let failure = scene
            .seal_explicit(&audit, &birth, frontier, fresh)
            .expect_err("moved native truth refuses the seal");
        assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    }
}

// ---- Paid, versioned production-seal scan ----

/// One scene staged for a production seal: `calls` healthy create
/// calls on distinct threads, their claims prepared and the
/// collection audited once.
fn metered_seal_scene(calls: usize) -> (Scene, BootstrapReceipt, JournalAuditReceipt) {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    for thread in 1..=calls as u64 {
        let begin = begin_bytes(thread, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
        assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    }
    let proof = scene.attest_calls(calls);
    let bootstrap = scene.bootstrap(proof, 0);
    scene.install_observed_closure();
    scene.prepare_claims();
    let audit = scene.audit();
    let cell = ScriptedFaultCell::steady(audit.fault_after);
    scene
        .adapter
        .audit_collected(&mut scene.model, &audit, &cell)
        .expect("clean collection audits");
    (scene, bootstrap, audit)
}

/// One bounded production seal poll on a held scan.
fn metered_seal_poll(
    scene: &mut Scene,
    audit: &JournalAuditReceipt,
    bootstrap: &BootstrapReceipt,
    barrier: &mut SealBarrierState,
    budget: &mut usize,
) -> SealAttempt {
    scene.adapter.seal_wait.set(SealWait::None);
    scene.adapter.seal_awaits_terminal.set(false);
    let frontier = scene.adapter.consumed_frontier();
    let mut births =
        ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(bootstrap));
    let mut pools = SealPools::shared(budget);
    scene.adapter.seal_domain_inner(
        &mut scene.model,
        audit,
        bootstrap,
        frontier,
        &mut births,
        None,
        barrier,
        &mut pools,
    )
}

/// One direct scan step under the scene's key and frontier.
fn metered_scan(
    scene: &Scene,
    audit: &JournalAuditReceipt,
    bootstrap: &BootstrapReceipt,
    state: &mut SealBarrierState,
    budget: usize,
) -> (BarrierCheck, usize) {
    let before = scene.adapter.barrier_row_visits_for_test();
    let mut budget = budget;
    let check = scene.adapter.scan_seal_inputs(
        state,
        scene.adapter.consumed_frontier().0,
        &mut budget,
        bootstrap.proof().key,
        bootstrap.birth_cut(),
        audit,
        SealScanMode::Seal,
    );
    (check, scene.adapter.barrier_row_visits_for_test() - before)
}

/// Finding 1: a one-credit conversion on a table past one slice pays
/// every row, identity and prepaid application unit one per poll;
/// the deciding poll visits no row and debits no scan unit, and the
/// application's own row visits never exceed what was prepaid. The
/// poll bound comes from the charge model. Two scenes pin each
/// table's charge on its own: 101 calls alone (the open charge must
/// cover them), and the same calls beside a 2000-row foreign refused
/// shelf whose visits outweigh the open rows' whole charge (the
/// refused charge must cover it).
#[test]
fn seal_metered_one_credit_conversion_prepays_its_apply() {
    metered_one_credit_conversion(0);
    metered_one_credit_conversion(2000);
}

fn metered_one_credit_conversion(refused_shelf: usize) {
    let (mut scene, bootstrap, audit) = metered_seal_scene(101);
    if refused_shelf > 0 {
        // Clear foreign refused rows bar nothing, but the
        // conversion's refused selection still visits them.
        scene
            .adapter
            .populate_foreign_refused_rows_for_test(refused_shelf);
    }
    let image = (COOKIE, EXEC);
    let rows = scene.adapter.open.len() + scene.adapter.refused.len();
    assert!(rows > SCOPED_RECOVERY_SLICE, "past one slice: {rows}");
    let bound = scene.adapter.seal_charge_bound_for_test(image);
    let mut barrier = SealBarrierState::default();
    let units0 = scene.adapter.seal_scan_units_for_test();
    let mut polls = 0usize;
    let outcome = loop {
        assert!(
            polls < bound,
            "decides within the charge-model bound {bound}"
        );
        let visits = scene.adapter.barrier_row_visits_for_test();
        let units = scene.adapter.seal_scan_units_for_test();
        let applied = scene.adapter.seal_apply_visits_for_test();
        let mut budget = 1;
        let attempt = metered_seal_poll(&mut scene, &audit, &bootstrap, &mut barrier, &mut budget);
        polls += 1;
        let visits = scene.adapter.barrier_row_visits_for_test() - visits;
        let units = scene.adapter.seal_scan_units_for_test() - units;
        match attempt {
            SealAttempt::Yielded => {
                assert_eq!(units, 1, "poll {polls}: one unit per yielded poll");
                assert!(visits <= 1, "poll {polls}: at most one row");
                assert_eq!(budget, 0, "poll {polls}: the slice is spent");
                assert_eq!(
                    scene.adapter.seal_apply_visits_for_test(),
                    applied,
                    "poll {polls}: nothing applies before the decision"
                );
            }
            SealAttempt::Decided(outcome) => {
                assert_eq!(visits, 0, "the deciding poll visits no row");
                assert_eq!(units, 0, "the deciding poll debits no scan unit");
                let apply = scene.adapter.seal_apply_visits_for_test() - applied;
                let prepaid = barrier.progress_for_test().expect("held scan").prepaid;
                assert!(apply > 0, "conversion visits its tables");
                assert!(
                    apply <= prepaid,
                    "application visits {apply} are covered by the prepay {prepaid}"
                );
                break outcome;
            }
        }
    };
    let success = outcome.expect("the metered conversion seals");
    assert_eq!(success.prefix.settled().len(), 101);
    let progress = barrier.progress_for_test().expect("held scan");
    assert_eq!(
        scene.adapter.seal_scan_units_for_test() - units0,
        rows + progress.identities + progress.prepaid,
        "rows + identities + prepay, each paid once"
    );
    assert!(
        polls > SCOPED_RECOVERY_SLICE,
        "one unit per poll across the table"
    );
    assert_eq!(
        scene.adapter.open.counts(),
        scene.adapter.open.recount_for_test()
    );
}

/// Twin: the same conversion with one unbounded poll decides at once
/// and pays the same units (the meter is the cost, not a pacing
/// artefact).
#[test]
fn seal_metered_unbounded_poll_pays_the_same_units() {
    let (mut scene, bootstrap, audit) = metered_seal_scene(101);
    let mut barrier = SealBarrierState::default();
    let rows = scene.adapter.open.len() + scene.adapter.refused.len();
    let units0 = scene.adapter.seal_scan_units_for_test();
    let mut budget = usize::MAX;
    let SealAttempt::Decided(outcome) =
        metered_seal_poll(&mut scene, &audit, &bootstrap, &mut barrier, &mut budget)
    else {
        panic!("an unbounded poll decides");
    };
    outcome.expect("seals");
    let progress = barrier.progress_for_test().expect("held scan");
    assert_eq!(
        scene.adapter.seal_scan_units_for_test() - units0,
        rows + progress.identities + progress.prepaid
    );
    assert_eq!(
        usize::MAX - budget,
        rows + progress.identities + progress.prepaid
    );
}

/// Finding 2, class twin: a no-op edit of each tracked seal input
/// drops both a partial and a completed scan (full rescan), while
/// the untouched control resumes (partial) or answers with zero
/// visits (completed). One row per tracked input.
#[test]
fn seal_scan_drops_on_every_tracked_input_edit() {
    type Edit = fn(&mut JournalAdapter);
    let edits: [(&str, Edit); 12] = [
        ("none", |_| {}),
        ("open", |a| {
            let k = *a.open.keys().next().unwrap();
            drop(a.open.get_mut(&k));
        }),
        ("refused", |a| {
            a.refused.edit();
        }),
        ("image_keys", |a| {
            a.image_keys.edit();
        }),
        ("claims", |a| {
            a.claims.edit();
        }),
        ("keys", |a| {
            a.keys.edit();
        }),
        ("tainted_images", |a| {
            a.tainted_images.edit();
        }),
        ("taint_evidence", |a| {
            a.taint_evidence.edit();
        }),
        ("taint_overflow", |a| {
            a.taint_overflow.edit();
        }),
        ("sightings", |a| {
            a.sightings.edit();
        }),
        ("voided_through", |a| {
            a.voided_through.edit();
        }),
        ("void_wiped", |a| {
            a.void_wiped.edit();
        }),
    ];
    for (name, edit) in edits {
        // Partial scan.
        let (mut scene, bootstrap, audit) = metered_seal_scene(101);
        let rows = scene.adapter.open.len() + scene.adapter.refused.len();
        let mut state = SealBarrierState::default();
        let (check, visits) = metered_scan(&scene, &audit, &bootstrap, &mut state, 3);
        assert_eq!((check, visits), (BarrierCheck::Yielded, 3), "{name}");
        edit(&mut scene.adapter);
        let (check, visits) = metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
        assert_eq!(check, BarrierCheck::Clear, "{name}");
        let want = if name == "none" { rows - 3 } else { rows };
        assert_eq!(visits, want, "{name}: partial scan after the edit");
        // Completed scan.
        edit(&mut scene.adapter);
        let (check, visits) = metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
        assert_eq!(check, BarrierCheck::Clear, "{name}");
        let want = if name == "none" { 0 } else { rows };
        assert_eq!(visits, want, "{name}: completed scan after the edit");
    }
}

/// Finding 2, semantic twin: a latched barrier drops when the
/// barring image gains its key (the cached Barrier would hold the
/// seal forever).
#[test]
fn seal_scan_barrier_drops_when_the_image_gains_a_key() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    let strange_image = ImageIdentity {
        task_cookie: COOKIE + 9,
        exec_id: EXEC,
    };
    let strange = begin_bytes_image(2, 1, create, 0, (COOKIE + 9, EXEC));
    scene.ingest(&strange);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.prepare_claims();
    let audit = scene.audit();
    let mut state = SealBarrierState::default();
    let (check, _) = metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
    assert_eq!(check, BarrierCheck::Barrier);
    let (check, visits) = metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
    assert_eq!(
        (check, visits),
        (BarrierCheck::Barrier, 0),
        "the latch answers retries"
    );
    let mut other = AttestationFixture::new(strange_image);
    scene
        .adapter
        .attest_key(&other.admit())
        .expect("the barring image attests");
    let (check, visits) = metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
    assert_ne!(check, BarrierCheck::Barrier, "a bound image no longer bars");
    assert!(visits > 0, "the stale latch was rescanned");
}

/// Finding 2, semantic twin: a completed Clear rescans after a new
/// claim of the same cardinality class arrives (the attribution it
/// decided on changed).
#[test]
fn seal_scan_clear_rescans_after_a_claim_arrives() {
    let (mut scene, bootstrap, audit) = metered_seal_scene(1);
    let rows = scene.adapter.open.len() + scene.adapter.refused.len();
    let mut state = SealBarrierState::default();
    let (check, _) = metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
    assert_eq!(check, BarrierCheck::Clear);
    let (_, visits) = metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
    assert_eq!(visits, 0, "an unchanged completed scan is reused");
    scene.attest();
    scene.prepare_claims();
    let (_, visits) = metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
    assert_eq!(visits, rows, "a claim arrival rescans every row");
}

/// Finding 2, semantic twin: a completed scan rescans when its key's
/// liveness changes (a refused key attributes nothing).
#[test]
fn seal_scan_rescans_when_key_liveness_changes() {
    let (mut scene, bootstrap, audit) = metered_seal_scene(1);
    let rows = scene.adapter.open.len() + scene.adapter.refused.len();
    let mut state = SealBarrierState::default();
    metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
    let key = bootstrap.proof().key;
    scene.adapter.keys.edit().get_mut(&key).unwrap().refused = true;
    let (_, visits) = metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
    assert_eq!(visits, rows, "a liveness change rescans");
}

/// The indexed liveness lookup equals membership in the image's
/// live key list, for every key and image, before and after keys
/// stop.
#[test]
fn seal_live_for_image_matches_live_key_list() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let other_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let mut other = AttestationFixture::new(other_image);
    scene.adapter.attest_key(&other.admit()).expect("attests");
    let check = |adapter: &JournalAdapter| {
        let images: Vec<(u64, u64)> = adapter.image_keys.keys().copied().collect();
        for image in images.iter().copied().chain([(COOKIE + 7, EXEC)]) {
            let live = adapter.live_keys_for_image(image);
            for key in adapter.keys.keys() {
                assert_eq!(
                    adapter.live_for_image(image, key),
                    live.contains(key),
                    "{image:?} {key:?}"
                );
            }
        }
    };
    check(&scene.adapter);
    scene
        .adapter
        .keys
        .edit()
        .get_mut(&proof.key)
        .unwrap()
        .refused = true;
    check(&scene.adapter);
}

/// The maintained open-table counts equal a recount after every
/// mutation class: begin, end, abandon, synthetic rows, conversion,
/// removal and clear.
#[test]
fn seal_open_counts_match_recount_at_every_mutation() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let same = |scene: &Scene, at: &str| {
        assert_eq!(
            scene.adapter.open.counts(),
            scene.adapter.open.recount_for_test(),
            "{at}"
        );
    };
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    same(&scene, "begin");
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    same(&scene, "end");
    let doomed = begin_bytes(2, 1, create, 0);
    scene.ingest(&doomed);
    scene.ingest(&abandon_bytes(
        2,
        1,
        JOURNAL_REASON_ENTRY_COLLISION,
        (COOKIE, EXEC),
    ));
    same(&scene, "abandon");
    scene.adapter.populate_foreign_open_rows_for_test(5);
    same(&scene, "synthetic");
    let bootstrap = scene.bootstrap(proof, 0);
    let _ = scene.seal(&bootstrap);
    same(&scene, "seal");
    let k = *scene.adapter.open.keys().next().unwrap();
    scene.adapter.open.remove(&k);
    same(&scene, "remove");
    scene.adapter.open.clear();
    same(&scene, "clear");
    assert_eq!(
        scene.adapter.open.counts(),
        seal_inputs::OpenCounts::default()
    );
}

/// The disposed-frame terminal check is metered: one unit per poll
/// on a table past one slice, resuming, then answering with zero
/// visits once finished.
#[test]
fn seal_awaits_only_scan_is_metered() {
    let (scene, bootstrap, audit) = metered_seal_scene(101);
    let rows = scene.adapter.open.len() + scene.adapter.refused.len();
    let frontier = scene.adapter.consumed_frontier();
    let mut state = SealBarrierState::default();
    let units0 = scene.adapter.seal_scan_units_for_test();
    let mut polls = 0usize;
    let bound = scene.adapter.seal_charge_bound_for_test((COOKIE, EXEC));
    loop {
        assert!(polls < bound, "finishes within the charge-model bound");
        let units = scene.adapter.seal_scan_units_for_test();
        let mut budget = 1;
        let answer = scene.adapter.awaits_future_terminal_bounded(
            &mut state,
            &bootstrap,
            frontier,
            &audit,
            &mut budget,
        );
        polls += 1;
        let spent = scene.adapter.seal_scan_units_for_test() - units;
        match answer {
            None => assert_eq!((spent, budget), (1, 0), "poll {polls}"),
            Some(_) => {
                assert!(spent <= 1, "the finishing poll pays at most its unit");
                break;
            }
        }
    }
    let progress = state.progress_for_test().expect("held scan");
    assert!(progress.done);
    assert_eq!(
        scene.adapter.seal_scan_units_for_test() - units0,
        rows + progress.identities
    );
    let before = scene.adapter.seal_scan_units_for_test();
    let mut budget = 1;
    assert!(
        scene
            .adapter
            .awaits_future_terminal_bounded(&mut state, &bootstrap, frontier, &audit, &mut budget)
            .is_some()
    );
    assert_eq!(
        scene.adapter.seal_scan_units_for_test(),
        before,
        "cached answer"
    );
    assert_eq!(budget, 1);
}

/// Drive one-credit production seal polls to a decision on a held
/// scan, proving each yielded poll pays exactly one unit and the
/// deciding poll visits no row and pays no scan unit. Returns the
/// outcome, the application's row visits and the prepaid units.
fn drive_metered_seal(
    scene: &mut Scene,
    audit: &JournalAuditReceipt,
    bootstrap: &BootstrapReceipt,
) -> (Result<SealSuccess, SealFailure>, usize, usize) {
    let bound = scene.adapter.seal_charge_bound_for_test((COOKIE, EXEC));
    let mut barrier = SealBarrierState::default();
    let mut polls = 0usize;
    loop {
        assert!(
            polls < bound,
            "decides within the charge-model bound {bound}"
        );
        let visits = scene.adapter.barrier_row_visits_for_test();
        let units = scene.adapter.seal_scan_units_for_test();
        let applied = scene.adapter.seal_apply_visits_for_test();
        let mut budget = 1;
        let attempt = metered_seal_poll(scene, audit, bootstrap, &mut barrier, &mut budget);
        polls += 1;
        let visits = scene.adapter.barrier_row_visits_for_test() - visits;
        let units = scene.adapter.seal_scan_units_for_test() - units;
        let applied = scene.adapter.seal_apply_visits_for_test() - applied;
        match attempt {
            SealAttempt::Yielded => {
                assert_eq!((units, budget), (1, 0), "poll {polls}: one paid unit");
                assert!(visits <= 1, "poll {polls}: at most one row");
                assert_eq!(
                    applied, 0,
                    "poll {polls}: nothing applies before the decision"
                );
            }
            SealAttempt::Decided(outcome) => {
                assert_eq!(
                    (visits, units),
                    (0, 0),
                    "the deciding poll pays no scan unit"
                );
                let prepaid = barrier.progress_for_test().expect("held scan").prepaid;
                return (outcome, applied, prepaid);
            }
        }
    }
}

/// Stage claims and audit the collection for a metered seal over
/// whatever `scene` holds.
fn metered_prepare(scene: &mut Scene) -> JournalAuditReceipt {
    scene.install_observed_closure();
    scene.prepare_claims();
    let audit = scene.audit();
    let cell = ScriptedFaultCell::steady(audit.fault_after);
    scene
        .adapter
        .audit_collected(&mut scene.model, &audit, &cell)
        .expect("clean collection audits");
    audit
}

/// A taint decision prepays its synchronous drain: two staged calls
/// sharing one entry-time identity are an ambiguity, so the seal
/// taints the image and drains every staged table. Driven at one
/// credit per poll over a table past one slice, the drain's row
/// visits are positive and never exceed the prepaid units; zeroing
/// or under-pricing the taint charge fails here.
#[test]
fn seal_metered_taint_prepays_its_drain() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    // Foreign rows cloned from the staged begin share its identity:
    // the claim check finds more than one staged call per claim.
    scene.adapter.populate_foreign_open_rows_for_test(100);
    let bootstrap = scene.bootstrap(proof, 0);
    let audit = metered_prepare(&mut scene);
    let rows = scene.adapter.open.len() + scene.adapter.refused.len();
    assert!(rows > SCOPED_RECOVERY_SLICE, "past one slice: {rows}");
    let (outcome, apply, prepaid) = drive_metered_seal(&mut scene, &audit, &bootstrap);
    let failure = outcome.expect_err("an ambiguous claim taints");
    assert_eq!(failure.gap, JournalGap::ImageTainted);
    assert!(apply > 0, "the drain visits its tables");
    assert_eq!(
        prepaid,
        rows * SEAL_TAINT_PASSES,
        "the taint prepays its drain over every staged row"
    );
    assert!(
        apply <= prepaid,
        "drain visits {apply} within the prepay {prepaid}"
    );
}

/// A doom decision prepays its live-set build: an unbounded
/// abandonment refuses the key, and the doom freezes the image's
/// live keys. Driven at one credit per poll over a table past one
/// slice, the live-set visits are positive and never exceed the
/// prepaid units; zeroing the doom charge fails here.
#[test]
fn seal_metered_doom_prepays_its_live_set() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let outer = begin_bytes(1, 1, create, 0);
    let inner = begin_bytes(1, 2, create, 0);
    assert_eq!(scene.ingest(&outer), JournalDisposition::BeginAdmitted);
    assert_eq!(scene.ingest(&inner), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    scene.adapter.populate_foreign_open_rows_for_test(100);
    let bootstrap = scene.bootstrap(proof, 0);
    let audit = metered_prepare(&mut scene);
    let keys = scene
        .adapter
        .image_keys
        .get(&(COOKIE, EXEC))
        .map_or(0, Vec::len);
    assert!(keys > 0);
    let (outcome, apply, prepaid) = drive_metered_seal(&mut scene, &audit, &bootstrap);
    let failure = outcome.expect_err("an unbounded abandonment dooms the key");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    assert!(apply > 0, "the doom builds its live set");
    assert_eq!(
        prepaid,
        keys * SEAL_DOOM_KEY_PASSES,
        "the doom prepays its key passes"
    );
    assert!(
        apply <= prepaid,
        "live-set visits {apply} within the prepay {prepaid}"
    );
}

/// Round 8: the paid scan tells an unbound barrier still in flight
/// at the cut (no terminal at or below the frontier) from settled
/// unbound history, and only the in-flight one offers its single
/// grace frame. RED before the fix: no in-flight fact existed, so
/// every unbound barrier retried the immutable frame into the
/// no-progress void.
#[test]
fn seal_unbound_barrier_in_flight_offers_one_grace_frame() {
    // (shape, settled): an in-flight open row alone qualifies; a
    // settled open row, a refused row, or a refused row beside an
    // in-flight one (mixed) keeps the retry.
    for (shape, settled) in [
        ("in_flight", false),
        ("settled", true),
        ("refused", true),
        ("mixed", true),
    ] {
        let (mut scene, bootstrap, audit) = metered_seal_scene(3);
        let frontier = scene.adapter.consumed_frontier().0;
        match shape {
            "in_flight" => scene
                .adapter
                .populate_unbound_barrier_row_for_test(frontier),
            "settled" => scene
                .adapter
                .populate_unbound_settled_barrier_row_for_test(frontier),
            "refused" => scene
                .adapter
                .populate_unbound_refused_barrier_row_for_test(frontier),
            _ => {
                scene
                    .adapter
                    .populate_unbound_barrier_row_for_test(frontier);
                scene
                    .adapter
                    .populate_unbound_refused_barrier_row_for_test(frontier);
            }
        }
        let mut barrier = SealBarrierState::default();
        let mut budget = usize::MAX;
        let SealAttempt::Decided(Err(failure)) =
            metered_seal_poll(&mut scene, &audit, &bootstrap, &mut barrier, &mut budget)
        else {
            panic!("the unbound row barriers the seal");
        };
        assert_eq!(failure.gap, JournalGap::BoundNotReady);
        assert_eq!(scene.adapter.last_seal_wait(), SealWait::UnboundStaging);
        if settled {
            assert_eq!(scene.adapter.seal_unbound_in_flight.get(), None);
            assert!(
                !scene.adapter.take_unbound_in_flight_grace(frontier),
                "{shape}: settled unbound history retries toward the void shed"
            );
        } else {
            assert_eq!(scene.adapter.seal_unbound_in_flight.get(), Some(frontier));
            assert!(
                scene.adapter.take_unbound_in_flight_grace(frontier),
                "a BEGIN in flight at the cut is future input"
            );
            assert!(
                scene.adapter.take_unbound_in_flight_grace(frontier),
                "the same frame asking again keeps its grace"
            );
            assert!(
                !scene.adapter.take_unbound_in_flight_grace(frontier + 1),
                "a row that already had its grace frame retries later"
            );
        }
    }
}

/// The grace rule alone: every barrier row newer than the last
/// grant, or the granted frame asking again.
#[test]
fn seal_unbound_in_flight_grace_rule() {
    for (min, granted, frontier, grants) in [
        (None, 0, 10, false),
        (Some(10), 0, 10, true),
        (Some(10), 10, 10, true),
        (Some(10), 10, 11, false),
        (Some(11), 10, 12, true),
        (Some(9), 10, 12, false),
    ] {
        assert_eq!(
            unbound_in_flight_grace_applies(min, granted, frontier),
            grants,
            "min={min:?} granted={granted} frontier={frontier}"
        );
    }
}

/// Ruling O6-2b at the seal layer: a pre-key release quarantines
/// the image only up to the disposal's fence, excuses the released
/// call's late terminal while quarantined, and the next attest
/// above the fence lifts it. RED before: the pre-key disposal
/// promoted a permanent taint, so the attest refused forever.
#[test]
fn object_journal_pregrant_release_recovers_at_the_next_attest() {
    let mut scene = Scene::new(image_default());
    let sign = function_id("C_SignInit");
    let mut begin = begin_bytes(1, 1, sign, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    *scene.adapter.voided_through.edit() = 5;
    let failure = scene.adapter.refuse_pregrant_disposed_raw(
        &mut scene.model,
        &[((COOKIE, EXEC), (1, 1), sign)],
        5,
        JournalGap::PregrantNonAdmission,
    );
    assert_eq!(failure.gap, JournalGap::PregrantNonAdmission);
    assert_eq!(failure.gap.label(), "pregrant_nonadmission");
    assert!(scene.adapter.is_tainted((COOKIE, EXEC)), "quarantined");
    assert!(
        scene.adapter.taint_lifts_at_fence_for_test((COOKIE, EXEC)),
        "the quarantine evidences only the fenced disposal"
    );
    let end = end_bytes(
        &begin,
        p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS,
        0,
        ENTRY_NS + 50,
    );
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin),
        "the released call's late terminal keeps its disposition"
    );
    assert!(
        scene.adapter.taint_lifts_at_fence_for_test((COOKIE, EXEC)),
        "the excused terminal never makes the quarantine permanent"
    );
    let admitted = scene.fixture.admit();
    scene
        .adapter
        .attest_key(&admitted)
        .expect("the image re-enters Joint above the fence");
    assert!(!scene.adapter.is_tainted((COOKIE, EXEC)), "lifted");
}

/// Site table, S1-only subject without a minted key: an S1-only
/// original whose subject key was never minted is an affecting call
/// no Joint feed owns, so the image's object state is unprovable for
/// the rest of that image's life (a new exec is a new image). The
/// taint is permanent by design and disclosed at every later birth
/// claim on the image (`joint_birth_claim_ImageTainted`); no void or
/// later quiet cut may lift it. The live-shaped twin is
/// `key_operation_s1only_sibling_mixed_loss_overrides_proof_refusal`.
#[test]
fn object_journal_unminted_s1only_subject_taints_its_image_permanently() {
    let mut scene = Scene::new(image_default());
    let sign = function_id("C_SignInit");
    let mut begin = begin_bytes(1, 1, sign, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    let _ = scene.ingest(&begin);
    let end = end_bytes(
        &begin,
        p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS,
        0,
        ENTRY_NS + 50,
    );
    let _ = scene.ingest(&end);
    let image = scene.adapter.pose_unminted_s1only_subject_for_test((1, 1));
    let frontier = scene.adapter.consumed_through;
    let (failure, pending) = scene
        .adapter
        .refuse_s1only_subjects(&mut scene.model)
        .expect("one S1-only subject");
    assert!(pending.is_none(), "settles inline");
    assert_eq!(failure.gap, JournalGap::ImageTainted);
    assert!(scene.adapter.is_tainted(image), "the image is tainted");
    assert_eq!(
        scene.adapter.taint_evidence_for_test(image),
        Some(None),
        "the taint carries no fence: no void can lift it"
    );
    // Even a void past every consumed ordinal leaves it in place.
    *scene.adapter.voided_through.edit() = frontier.saturating_add(1_000);
    assert!(!scene.adapter.taint_lifts_at_fence_for_test(image));
    assert!(!scene.adapter.lift_fenced_image_taint(image));
    assert!(scene.adapter.is_tainted(image), "still tainted");
}

/// Site twin over a fenced taint: the same unminted S1-only subject
/// on an image that already carries fenced (liftable) evidence
/// leaves permanent evidence, so a void past the old fence lifts
/// nothing.
#[test]
fn object_journal_unminted_s1only_subject_permanentizes_a_fenced_taint() {
    let mut scene = Scene::new(image_default());
    let sign = function_id("C_SignInit");
    let mut begin = begin_bytes(1, 1, sign, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    let _ = scene.ingest(&begin);
    let end = end_bytes(
        &begin,
        p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS,
        0,
        ENTRY_NS + 50,
    );
    let _ = scene.ingest(&end);
    let image = scene.adapter.pose_unminted_s1only_subject_for_test((1, 1));
    let frontier = scene.adapter.consumed_through;
    // A fenced quarantine (the pre-grant shape) already covers the
    // image: the unowned subject must still make it permanent.
    scene.adapter.note_image_taint_at(image, Some(frontier));
    assert_eq!(
        scene.adapter.taint_evidence_for_test(image),
        Some(Some(frontier))
    );
    let (failure, pending) = scene
        .adapter
        .refuse_s1only_subjects(&mut scene.model)
        .expect("one S1-only subject");
    assert!(pending.is_none(), "settles inline");
    assert_eq!(failure.gap, JournalGap::ImageTainted);
    assert!(scene.adapter.is_tainted(image), "the image is tainted");
    assert_eq!(
        scene.adapter.taint_evidence_for_test(image),
        Some(None),
        "the taint carries no fence: no void can lift it"
    );
    // Even a void past every consumed ordinal leaves it in place.
    *scene.adapter.voided_through.edit() = frontier.saturating_add(1_000);
    assert!(!scene.adapter.taint_lifts_at_fence_for_test(image));
    assert!(!scene.adapter.lift_fenced_image_taint(image));
    assert!(scene.adapter.is_tainted(image), "still tainted");
}

/// Twin: a state-changing pre-grant-released call that returns only
/// after the lift is unattributed state change and still taints;
/// a neutral one with a clean return is excused.
#[test]
fn object_journal_pregrant_release_state_changing_terminal_after_lift_taints() {
    for (name, taints) in [("C_CreateObject", true), ("C_SignInit", false)] {
        let mut scene = Scene::new(image_default());
        let function = function_id(name);
        let mut begin = begin_bytes(1, 1, function, 0);
        if !taints {
            put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
            begin[126] = 1;
        }
        *scene.adapter.voided_through.edit() = 5;
        scene.adapter.refuse_pregrant_disposed_raw(
            &mut scene.model,
            &[((COOKIE, EXEC), (1, 1), function)],
            5,
            JournalGap::PregrantNonAdmission,
        );
        assert!(scene.adapter.lift_fenced_image_taint((COOKIE, EXEC)));
        let action = if taints {
            OBJECT_ACTION_CREATE
        } else {
            p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS
        };
        let end = end_bytes(&begin, action, 0, ENTRY_NS + 50);
        let _ = scene.ingest(&end);
        assert_eq!(
            scene.adapter.image_refused((COOKIE, EXEC)),
            taints,
            "{name}"
        );
    }
}

/// Class site: every lift to a clean image purges state-changing
/// absences. RED before: a fenced lift kept the dropped create's
/// absence, so its late ABANDON was excused blindly on the clean
/// image instead of promoting.
#[test]
fn object_journal_fenced_lift_purges_state_changing_absences() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
    for (name, taints) in [("C_CreateObject", true), ("C_SignInit", false)] {
        let mut scene = Scene::new(image_default());
        let function = function_id(name);
        let mut begin = begin_bytes(1, 1, function, 0);
        if !taints {
            put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
            begin[126] = 1;
        }
        assert_eq!(
            scene.ingest(&begin),
            JournalDisposition::BeginAdmitted,
            "{name}"
        );
        *scene.adapter.voided_through.edit() = 5;
        scene.adapter.taint_image_at(
            (COOKIE, EXEC),
            TaintCause::Contradiction(JournalContradiction::TerminalBeforeBegin),
            Some(5),
        );
        assert!(
            scene.adapter.lift_fenced_image_taint((COOKIE, EXEC)),
            "{name}"
        );
        let abandon = abandon_bytes(1, 1, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST, (COOKIE, EXEC));
        let _ = scene.ingest(&abandon);
        assert_eq!(
            scene.adapter.image_refused((COOKIE, EXEC)),
            taints,
            "{name}"
        );
    }
}

/// The typed O6-2b disclosure reason: exact count, frozen label,
/// and no reason for any other gap.
#[test]
fn pregrant_loss_gap_reason_is_typed_and_exact() {
    use super::joint_driver::pregrant_loss_gap_reason;
    assert_eq!(
        pregrant_loss_gap_reason(JournalGap::PregrantNonAdmission, 3).as_deref(),
        Some("joint_pregrant_nonadmission_history_loss calls=3")
    );
    assert_eq!(
        pregrant_loss_gap_reason(JournalGap::PregrantRawLoss, 1).as_deref(),
        Some("joint_pregrant_raw_loss_history_loss calls=1")
    );
    assert_eq!(pregrant_loss_gap_reason(JournalGap::ImageTainted, 1), None);
}

/// The grace keys on the lowest in-flight row: an older in-flight
/// row that already had its grace frame keeps the retry even beside
/// a newer one (a max would re-grant the orphan forever).
#[test]
fn seal_unbound_in_flight_grace_keys_on_the_oldest_row() {
    let (mut scene, bootstrap, audit) = metered_seal_scene(3);
    let frontier = scene.adapter.consumed_frontier().0;
    assert!(frontier >= 2, "room for an older in-flight row");
    scene
        .adapter
        .populate_unbound_in_flight_row_at_for_test((u64::MAX, 1), frontier - 1);
    scene
        .adapter
        .populate_unbound_barrier_row_for_test(frontier);
    let mut barrier = SealBarrierState::default();
    let mut budget = usize::MAX;
    let SealAttempt::Decided(Err(_)) =
        metered_seal_poll(&mut scene, &audit, &bootstrap, &mut barrier, &mut budget)
    else {
        panic!("the unbound rows barrier the seal");
    };
    assert_eq!(
        scene.adapter.seal_unbound_in_flight.get(),
        Some(frontier - 1)
    );
    // The older row already had its grace at its own frame.
    scene.adapter.unbound_grace_through.set(frontier - 1);
    assert!(
        !scene.adapter.take_unbound_in_flight_grace(frontier),
        "the orphaned older row retries toward the void shed"
    );
}
