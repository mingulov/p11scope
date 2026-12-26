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
/// In place of [`COOKIE`]: the kernel could not say which process it was.
const NAMELESS: u64 = 0;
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
