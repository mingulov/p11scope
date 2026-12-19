//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Length-trailer seal tests: the settled 648 END carries its
//! trailer, and a relay outer's END carries its suppressed nested
//! inner's signature length onto the verify key row exactly once.

use super::{
    CkRv, ENTRY_NS, EdgeSemantics, EvidenceTag, InferredStatus, JointScene, JointStaging,
    KeyFamily, KeyUseReducer, LengthOutcome, RSA_PKCS, SealApplyOutcome, ShapedS1, SizeDetail,
    begin_bytes, decode_journal_record, end_bytes_absent, function_id, init_capture, op_capture,
    prepare_call,
};

/// The seal carries the settled 648 END's validated trailer into the
/// settled call (never into correlation).
#[test]
fn keymeta_seal_carries_length_trailer() {
    use p11scope_ebpf_common::evidence_table::{
        LENGTH_KIND_SCELL, LENGTH_STATUS_OK, LENGTH_TRAILER_VERSION,
    };
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_END_FULL_BYTES, JOURNAL_END_LENGTH_BYTES, JournalRecord, LengthTrailer,
    };
    let mut scene = JointScene::new();
    let fid = function_id("C_Sign");
    let begin = begin_bytes(1, 1, fid, 0);
    let mut full = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
    full[24 + 108..24 + 112].copy_from_slice(&fid.to_le_bytes());
    let trailer = LengthTrailer {
        version: LENGTH_TRAILER_VERSION,
        kind: LENGTH_KIND_SCELL,
        status: LENGTH_STATUS_OK,
        reserved: [0; 4],
        value: 256,
    };
    // SAFETY: the frozen repr(C) trailer holds only initialized
    // integer fields; the journal validator re-checks it on ingest.
    let trailer_bytes: &[u8] =
        unsafe { std::slice::from_raw_parts((&trailer as *const LengthTrailer).cast::<u8>(), 16) };
    let mut wire = vec![0u8; JOURNAL_END_LENGTH_BYTES];
    wire[..JOURNAL_END_FULL_BYTES].copy_from_slice(&full);
    wire[2..4].copy_from_slice(&(JOURNAL_END_LENGTH_BYTES as u16).to_le_bytes());
    wire[JOURNAL_END_FULL_BYTES..].copy_from_slice(trailer_bytes);
    let record = decode_journal_record(&wire, &scene.descriptors).expect("648 decodes");
    let JournalRecord::End(end) = record else {
        panic!("END input");
    };
    let admitted = scene
        .fixture
        .admit_original_event("C_Sign", end.payload_base().event);
    scene.adapter.attest_key(&admitted).expect("call attests");
    scene.ingest(&begin);
    scene.ingest(&wire);
    let success = scene.seal().expect("quantum seals");
    assert_eq!(success.prefix.settled().len(), 1);
    assert_eq!(
        success.prefix.settled()[0].length,
        Some(LengthOutcome::Value(256)),
        "the settled call carries its trailer"
    );
}

/// Nested verify, userspace half (the BPF half is the nest tracker's
/// count-once fold plus the length relay): Firefox NSS verifies
/// through `C_VerifySignatureInit` + `C_VerifySignature`, and softokn
/// runs its own `C_Verify` inside. That inner is suppressed in BPF
/// (no STATS, no START, no END), so userspace sees exactly the two
/// application calls; the outer's END carries the inner's relayed
/// signature length (V-scalar 256). The verify key row completes
/// exactly once, sized RSA-2048 from `verify_input`, with one started
/// and one completed operation: no second call, no unknown-key
/// nested row. Its base-form twin (no nested inner, so no relay)
/// completes once, unsized, with the no-evidence reason.
#[test]
fn keymeta_nested_verify_relay_completes_key_row_once_sized() {
    use crate::keymeta::REASON_NO_LENGTH_EVIDENCE;
    for relayed in [true, false] {
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
        let mut scene = JointScene::new();
        let bootstrap = scene.bootstrap();
        let mut staging = JointStaging::select_joint(Some(&bootstrap));
        let mut joint = EdgeSemantics::default();
        let mut keyuse = KeyUseReducer::new();
        let mut sink = Vec::new();
        assert!(keyuse.key_sizes_enabled(), "sizes ride flag-on");
        let calls = [
            ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
            ShapedS1::shaped(
                "C_VerifySignatureInit",
                CkRv::OK.0,
                RSA_PKCS,
                init_capture(),
            ),
            ShapedS1 {
                length_value: relayed.then_some(256),
                ..ShapedS1::shaped("C_VerifySignature", CkRv::OK.0, 0, op_capture())
            },
        ];
        for call in &calls {
            prepare_call(&mut scene, &mut staging, call);
            let success = scene.seal().expect("quantum seals");
            assert_eq!(success.prefix.settled().len(), 1, "{}: one call", call.name);
            assert_eq!(
                success.prefix.settled()[0].length,
                call.length_value.map(LengthOutcome::Value),
                "{} settles its relayed length or none",
                call.name
            );
            let (outcome, refused) = staging.apply_seal(
                &success,
                &scene.model,
                scene.adapter.ledger_mut(),
                &mut joint,
                &mut keyuse,
                instance,
                &mut sink,
                None,
            );
            assert_eq!(outcome, SealApplyOutcome::ReplayedOne, "{}", call.name);
            assert_eq!(refused, 0, "{}: no bound refusal", call.name);
        }
        let objects = scene.model.project().objects;
        assert_eq!(objects.len(), 1, "one verify key: {objects:?}");
        let aggregates = keyuse.aggregates();
        assert_eq!(aggregates.len(), 1, "one key row, no nested unknown row");
        let (bucket, counters) = aggregates.iter().next().expect("one row");
        assert_eq!(bucket.object, objects[0].id.as_u64(), "the verify key");
        assert_eq!(bucket.category, "verify");
        assert_eq!(bucket.role, "key");
        assert_eq!(
            (counters.started, counters.completed, counters.failed),
            (1, 1, 0),
            "relayed {relayed}: one application call, completed once"
        );
        assert_eq!(counters.unknown, 0);
        assert_eq!(counters.active, 0);
        let inferred = keyuse.inferred_map();
        let keys = inferred.get(bucket).expect("the verify row infers");
        assert_eq!(keys.family.value, Some(KeyFamily::Rsa));
        if relayed {
            assert_eq!(keys.size.status, InferredStatus::Inferred);
            assert_eq!(keys.size.completions, 1, "sized exactly once");
            let (detail, tag) = keys.size.detail.as_ref().expect("classified size");
            assert_eq!(*tag, EvidenceTag::VerifyInput);
            match detail {
                SizeDetail::Rsa {
                    size_class,
                    modulus_bytes,
                } => {
                    assert_eq!(*size_class, Some(2048));
                    assert_eq!(*modulus_bytes, 256);
                }
                other => panic!("expected an RSA size detail, got {other:?}"),
            }
        } else {
            assert_eq!(keys.size.status, InferredStatus::Unknown);
            assert_eq!(keys.size.completions, 0, "no length, no size completion");
            assert_eq!(keys.size.reason, Some(REASON_NO_LENGTH_EVIDENCE));
        }
    }
}
