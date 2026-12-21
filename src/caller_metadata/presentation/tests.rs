//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/caller_metadata/presentation.rs

use super::*;
use crate::caller_metadata::parse_cgroup_membership;
use scopekit_cgroup::acquire::{
    NumericAbsence as TestNumericAbsence, SampleValidity as TestValidity,
};
use std::time::Instant;

const DOCKER_ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const DOCKER_ID_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const POD_UID: &str = "12345678-1234-abcd-9876-1234567890ab";

fn uncommitted_for(path: &str) -> UncommittedSample {
    let bytes = format!("0::/{path}\n").into_bytes();
    let membership = parse_cgroup_membership(&bytes);
    let now = Instant::now();
    UncommittedSample {
        membership,
        validity: TestValidity::EndpointSampleOnly,
        numeric: TestNumericAbsence::NamespaceUnresolved,
        started: now,
        ended: now,
    }
}

fn uncommitted_bytes(bytes: &[u8]) -> UncommittedSample {
    let membership = parse_cgroup_membership(bytes);
    let now = Instant::now();
    UncommittedSample {
        membership,
        validity: TestValidity::EndpointSampleOnly,
        numeric: TestNumericAbsence::NamespaceUnresolved,
        started: now,
        ended: now,
    }
}

fn committed_for(path: &str) -> CallerMetadata {
    CallerMetadata::sampled(1, 10, 20, &uncommitted_for(path))
}

#[test]
fn pending_has_no_claims_and_zero_revision() {
    let pending = CallerMetadata::pending();
    assert_eq!(pending.status, MetadataStatus::Pending);
    assert_eq!(pending.reason, None);
    assert_eq!(pending.revision, 0);
    assert_eq!(pending.sample_started_ns, None);
    assert_eq!(pending.sample_ended_ns, None);
    assert_eq!(pending.validity, None);
    assert_eq!(pending.cgroup.status, CgroupStatus::Unknown);
    assert_eq!(pending.cgroup.reason, None);
    assert_eq!(pending.container.status, ContainerStatus::Unknown);
    assert_eq!(pending.container.id, None);
    assert_eq!(pending.pod.status, PodStatus::Unknown);
    assert_eq!(pending.pod.uid, None);

    let value = serde_json::to_value(pending).expect("pending serializes");
    assert_eq!(value["status"], "pending");
    assert!(value["reason"].is_null());
    assert_eq!(value["revision"], "0");
    assert!(value["sample_started_ns"].is_null());
    assert!(value["validity"].is_null());
    assert_eq!(value["cgroup"]["status"], "unknown");
}

#[test]
fn healthy_docker_sample_preserves_canonical_id() {
    let sample = uncommitted_for(&format!("docker/{DOCKER_ID}"));
    let metadata = CallerMetadata::sampled(7, 21_000_000_000, 21_000_020_000, &sample);
    assert_eq!(metadata.status, MetadataStatus::Sampled);
    assert_eq!(metadata.reason, None);
    assert_eq!(metadata.revision, 7);
    assert_eq!(
        metadata.validity,
        Some(MetadataValidity::EndpointSampleOnly)
    );
    assert_eq!(metadata.cgroup.status, CgroupStatus::Sampled);
    assert_eq!(
        metadata.cgroup.source,
        Some(CgroupSource::RetainedProcCgroup2Directory)
    );
    assert_eq!(metadata.cgroup.directory_inode, None);
    assert_eq!(
        metadata.cgroup.reason,
        Some(MetadataReason::NamespaceUnresolved)
    );
    let container = metadata.container;
    assert_eq!(container.status, ContainerStatus::Hint);
    assert_eq!(container.id.expect("docker id").as_str(), DOCKER_ID);
    assert_eq!(container.runtime, Some(RuntimeHint::Docker));
    assert_eq!(metadata.pod.status, PodStatus::Unknown);
    assert_eq!(metadata.pod.uid, None);

    let value = serde_json::to_value(metadata).expect("healthy serializes");
    assert_eq!(value["container"]["id"], DOCKER_ID);
    assert_eq!(value["container"]["runtime"], "docker");
    assert_eq!(value["validity"], "endpoint_sample_only");
}

#[test]
fn healthy_k8s_sample_carries_pod_and_container() {
    let sample = uncommitted_for(&format!("kubepods/burstable/pod{POD_UID}/{DOCKER_ID}"));
    let metadata = CallerMetadata::sampled(3, 100, 120, &sample);
    assert_eq!(metadata.status, MetadataStatus::Sampled);
    assert_eq!(
        metadata.container.id.expect("container").as_str(),
        DOCKER_ID
    );
    assert_eq!(metadata.container.runtime, Some(RuntimeHint::Unknown));
    assert_eq!(metadata.pod.uid.expect("pod").as_str(), POD_UID);
    assert_eq!(metadata.pod.status, PodStatus::Hint);

    let value = serde_json::to_value(metadata).expect("k8s serializes");
    assert_eq!(value["pod"]["uid"], POD_UID);
    assert_eq!(value["pod"]["source"], "cgroup_path_pattern");
}

#[test]
fn unrecognized_membership_is_sampled_with_unknown_hints() {
    let sample = uncommitted_for("user.slice/workload");
    let metadata = CallerMetadata::sampled(1, 50, 60, &sample);
    assert_eq!(metadata.status, MetadataStatus::Sampled);
    assert_eq!(metadata.cgroup.status, CgroupStatus::Sampled);
    assert_eq!(
        metadata.container.reason,
        Some(MetadataReason::Unrecognized)
    );
    assert_eq!(metadata.pod.reason, Some(MetadataReason::Unrecognized));
    assert_eq!(metadata.container.id, None);
    assert_eq!(metadata.pod.uid, None);
}

#[test]
fn refused_membership_clears_claims_with_cause() {
    let oversized = vec![b'x'; crate::caller_metadata::MAX_CGROUP_BYTES + 1];
    let sample = uncommitted_bytes(&oversized);
    let metadata = CallerMetadata::sampled(2, 70, 80, &sample);
    assert_eq!(metadata.status, MetadataStatus::Unknown);
    assert_eq!(metadata.reason, Some(MetadataReason::ByteLimit));
    assert_eq!(metadata.validity, None);
    assert_eq!(metadata.sample_started_ns, Some(70));
    assert_eq!(metadata.container.id, None);
    assert_eq!(metadata.pod.uid, None);
    assert_eq!(metadata.cgroup.directory_inode, None);
    assert_eq!(metadata.cgroup.reason, Some(MetadataReason::ByteLimit));
}

#[test]
fn acquisition_refusals_map_to_finite_unknown() {
    for (refusal, expected) in [
        (SampleRefusal::Cancelled, MetadataReason::Stopped),
        (SampleRefusal::DeadlineExceeded, MetadataReason::Deadline),
        (SampleRefusal::OriginalExited, MetadataReason::ProcessExited),
        (
            SampleRefusal::OriginalUnknown,
            MetadataReason::IdentityUnavailable,
        ),
        (
            SampleRefusal::MembershipOpenFailed,
            MetadataReason::ReadFailed,
        ),
        (
            SampleRefusal::MembershipReadFailed,
            MetadataReason::ReadFailed,
        ),
        (
            SampleRefusal::MembershipOversized,
            MetadataReason::ByteLimit,
        ),
        (
            SampleRefusal::ChangedDuringSample,
            MetadataReason::ChangedDuringSample,
        ),
    ] {
        let metadata = CallerMetadata::from_refusal(refusal, 11);
        assert_eq!(metadata.status, MetadataStatus::Unknown);
        assert_eq!(metadata.reason, Some(expected));
        assert_eq!(metadata.validity, None);
        assert_eq!(metadata.sample_started_ns, None);
        assert_eq!(metadata.container.id, None);
        assert_eq!(metadata.pod.uid, None);
        assert_eq!(metadata.cgroup.directory_inode, None);
    }
}

#[test]
fn parse_reasons_map_to_finite_metadata_reasons() {
    for (input, expected) in [
        (ParseReason::ByteLimit, MetadataReason::ByteLimit),
        (ParseReason::RowLimit, MetadataReason::RowLimit),
        (ParseReason::ComponentLimit, MetadataReason::LookupLimit),
        (ParseReason::ComponentTooLong, MetadataReason::Malformed),
        (ParseReason::Malformed, MetadataReason::Malformed),
        (ParseReason::MalformedEscape, MetadataReason::Malformed),
        (
            ParseReason::HierarchyUnsupported,
            MetadataReason::HierarchyUnsupported,
        ),
        (
            ParseReason::MembershipAmbiguous,
            MetadataReason::MembershipAmbiguous,
        ),
        (ParseReason::Unrecognized, MetadataReason::Unrecognized),
        (
            ParseReason::AmbiguousPattern,
            MetadataReason::AmbiguousPattern,
        ),
    ] {
        assert_eq!(MetadataReason::from(input), expected);
    }
}

#[test]
fn failed_refresh_clears_current_claims_atomically() {
    let sample = uncommitted_for(&format!("docker/{DOCKER_ID}"));
    let healthy = CallerMetadata::sampled(7, 100, 110, &sample);
    assert!(healthy.container.id.is_some());

    let failed = CallerMetadata::unknown(MetadataReason::ProcessExited, 8);
    assert_eq!(failed.status, MetadataStatus::Unknown);
    assert_eq!(failed.revision, 8);
    assert_eq!(failed.container.id, None);
    assert_eq!(failed.pod.uid, None);
    assert_eq!(failed.cgroup.directory_inode, None);
    assert_eq!(failed.sample_started_ns, None);
    assert!(healthy.container.id.is_some(), "old value untouched");
}

#[test]
fn migration_replaces_all_components_without_mixing() {
    let first = uncommitted_for(&format!("docker/{DOCKER_ID}"));
    let before = CallerMetadata::sampled(7, 100, 110, &first);
    let second = uncommitted_for(&format!("docker/{DOCKER_ID_B}"));
    let after = CallerMetadata::sampled(8, 200, 210, &second);
    assert_eq!(after.container.id.expect("new id").as_str(), DOCKER_ID_B);
    assert_eq!(before.container.id.expect("old id").as_str(), DOCKER_ID);
    assert_ne!(after.container.id, before.container.id);
    assert_eq!(after.revision, 8);
}

#[test]
fn stale_preserves_provenance() {
    let sample = uncommitted_for(&format!("docker/{DOCKER_ID}"));
    let healthy = CallerMetadata::sampled(7, 100, 110, &sample);
    let stale = healthy.to_stale();
    assert_eq!(stale.status, MetadataStatus::Stale);
    assert_eq!(stale.reason, Some(MetadataReason::RefreshOverdue));
    assert_eq!(stale.revision, healthy.revision);
    assert_eq!(stale.sample_started_ns, healthy.sample_started_ns);
    assert_eq!(stale.validity, healthy.validity);
    assert_eq!(stale.cgroup, healthy.cgroup);
    assert_eq!(stale.container, healthy.container);
    assert_eq!(stale.pod, healthy.pod);
}

#[test]
fn historical_preserves_provenance() {
    let sample = uncommitted_for(&format!("kubepods/burstable/pod{POD_UID}/{DOCKER_ID}"));
    let healthy = CallerMetadata::sampled(7, 100, 110, &sample);
    let frozen = healthy.to_historical();
    assert_eq!(frozen.status, MetadataStatus::Historical);
    assert_eq!(frozen.reason, healthy.reason);
    assert_eq!(frozen.cgroup, healthy.cgroup);
    assert_eq!(frozen.container, healthy.container);
    assert_eq!(frozen.pod, healthy.pod);

    let failed = CallerMetadata::unknown(MetadataReason::Deadline, 9);
    let frozen_failed = failed.to_historical();
    assert_eq!(frozen_failed.status, MetadataStatus::Historical);
    assert_eq!(frozen_failed.reason, Some(MetadataReason::Deadline));
}

#[test]
fn terminal_transitions_do_not_rewrite_history() {
    let sample = uncommitted_for(&format!("docker/{DOCKER_ID}"));
    let healthy = CallerMetadata::sampled(7, 100, 110, &sample);
    let frozen = healthy.to_historical();
    assert_eq!(frozen.to_stale(), frozen);
    assert_eq!(frozen.to_historical(), frozen);
    let stale_then_frozen = healthy.to_stale().to_historical();
    assert_eq!(stale_then_frozen.status, MetadataStatus::Historical);
    assert_eq!(stale_then_frozen.container, healthy.container);
}

#[test]
fn public_keys_are_exact_and_private_canary_absent() {
    let canary = "PRIVATE_CANARY_7f3a9c_never_publish";
    let sample = uncommitted_for(&format!("user.slice/{canary}"));
    let metadata = CallerMetadata::sampled(1, 10, 20, &sample);
    let value = serde_json::to_value(metadata).expect("metadata serializes");

    // `to_value` collects into a sorted map; the wire key set is what
    // matters (direct streaming preserves field order, same keys).
    fn sorted_keys(value: &serde_json::Value) -> Vec<&str> {
        let mut keys: Vec<&str> = value
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        keys
    }
    assert_eq!(
        sorted_keys(&value),
        vec![
            "cgroup",
            "container",
            "pod",
            "reason",
            "revision",
            "sample_ended_ns",
            "sample_started_ns",
            "status",
            "validity",
        ]
    );
    assert_eq!(
        sorted_keys(&value["cgroup"]),
        vec![
            "directory_inode",
            "mount_context",
            "reason",
            "source",
            "status",
        ]
    );
    assert_eq!(
        sorted_keys(&value["container"]),
        vec!["id", "reason", "runtime", "source", "status"]
    );
    assert_eq!(
        sorted_keys(&value["pod"]),
        vec!["reason", "source", "status", "uid"]
    );

    let rendered = serde_json::to_string(&value).expect("render");
    for forbidden in [
        canary,
        "PRIVATE_CANARY",
        "user.slice",
        "cgroup",
        "errno",
        "cookie",
        "comm",
        "argv",
        "/proc",
        "/sys/fs/cgroup",
    ] {
        // "cgroup" appears only inside reviewed finite labels, never the
        // raw path: the canary-carrying component must be absent.
        if forbidden == "cgroup" {
            continue;
        }
        assert!(
            !rendered.contains(forbidden),
            "private leak {forbidden:?} in {rendered}"
        );
    }
    let debug = format!("{metadata:?}");
    assert!(!debug.contains(canary), "canary in Debug");
    // Unrecognized input carries no hint sources; healthy twins prove
    // the reviewed `cgroup_path_pattern` label appears when sampled.
    assert!(value["container"]["source"].is_null());
    assert!(value["pod"]["source"].is_null());
    let healthy = uncommitted_for(&format!("docker/{DOCKER_ID}"));
    let rendered_healthy = serde_json::to_string(&CallerMetadata::sampled(1, 10, 20, &healthy))
        .expect("healthy renders");
    assert!(rendered_healthy.contains("cgroup_path_pattern"));
}

#[test]
fn off_omits_metadata_key_while_on_carries_object() {
    // Consumers own omission via `Option<CallerMetadata>` plus
    // `skip_serializing_if`; this packet proves the shape composes.
    let sample = uncommitted_for(&format!("docker/{DOCKER_ID}"));
    let healthy = CallerMetadata::sampled(7, 100, 110, &sample);
    let off = serde_json::json!({"id": "c0"});
    assert!(off.get("metadata").is_none());
    let on = serde_json::json!({"id": "c0", "metadata": healthy});
    assert_eq!(on["metadata"]["status"], "sampled");
    assert_eq!(on["metadata"]["container"]["id"], DOCKER_ID);
    let none: Option<CallerMetadata> = None;
    assert_eq!(
        serde_json::to_value(none).expect("none serializes"),
        serde_json::Value::Null
    );
}

#[test]
fn decimal_strings_roundtrip_above_2pow53() {
    let big = (1u64 << 53) + 1;
    let sample = uncommitted_for(&format!("docker/{DOCKER_ID}"));
    let metadata = CallerMetadata::sampled(big, big, u64::MAX, &sample);
    let value = serde_json::to_value(metadata).expect("big serializes");
    assert_eq!(value["revision"], "9007199254740993");
    assert_eq!(value["sample_started_ns"], "9007199254740993");
    assert_eq!(value["sample_ended_ns"], "18446744073709551615");
    for key in ["revision", "sample_started_ns", "sample_ended_ns"] {
        assert!(value[key].is_string(), "{key} must be a string");
        let parsed: u64 = value[key].as_str().expect("str").parse().expect("u64");
        let expected = if key == "sample_ended_ns" {
            u64::MAX
        } else {
            big
        };
        assert_eq!(parsed, expected);
    }
}

#[test]
fn numeric_positive_shape_uses_decimal_strings() {
    // Shape-only: direct literal, not the proof-gated production path.
    // Production positives require the absent mount-resolver proof.
    let cgroup = CgroupMetadata {
        status: CgroupStatus::Sampled,
        source: Some(CgroupSource::RetainedProcCgroup2Directory),
        directory_inode: Some((1u64 << 53) + 1),
        mount_context: Some(MountContext::new(0)),
        reason: None,
    };
    let value = serde_json::to_value(cgroup).expect("cgroup serializes");
    assert_eq!(value["directory_inode"], "9007199254740993");
    assert_eq!(value["mount_context"], "cg0");
    assert_eq!(MountContext::new(12).index(), 12);
    let rendered = serde_json::to_value(MountContext::new(12)).expect("ctx");
    assert_eq!(rendered, "cg12");
}

#[test]
fn never_sampled_pending_does_not_become_stale() {
    let pending = CallerMetadata::pending();
    assert_eq!(pending.to_stale(), pending);
}

#[test]
fn failed_refresh_keeps_unknown_reason_when_age_is_checked() {
    let unknown = CallerMetadata::from_refusal(SampleRefusal::MembershipReadFailed, 7);
    assert_eq!(unknown.to_stale(), unknown);
}

#[test]
fn concise_label_docker_container() {
    let m = committed_for(&format!("system.slice/docker-{DOCKER_ID}.scope"));
    assert_eq!(
        concise_scope_label(&m, false).as_deref(),
        Some(&*format!(
            "container {} (docker, cgroup hint)",
            &DOCKER_ID[..12]
        ))
    );
    assert_eq!(
        concise_scope_label(&m, true).as_deref(),
        Some(&*format!("container {DOCKER_ID} (docker, cgroup hint)"))
    );
}

#[test]
fn concise_label_kubernetes_pod() {
    let m = committed_for(&format!("kubepods/burstable/pod{POD_UID}/{DOCKER_ID}"));
    assert_eq!(
        concise_scope_label(&m, false).as_deref(),
        Some(&*format!(
            "pod {} / container {} (cgroup hint)",
            &POD_UID[..8],
            &DOCKER_ID[..12]
        ))
    );
}

#[test]
fn concise_label_unrecognised_and_host() {
    assert_eq!(
        concise_scope_label(
            &committed_for("user.slice/user-1000.slice/session-2.scope"),
            false
        ),
        None
    );
    // Lane ruling T5-1: the parser has no libpod grammar, so a
    // container-looking libpod path parses to CallerMetadata identical
    // to a host path (Sampled, no hints); a pure label function cannot
    // tell them apart, and the host-must-be-None rule governs both.
    // The "container: not recognised" string needs a parser
    // container-looking signal (a new derived field, out of scope here).
    assert_eq!(
        concise_scope_label(&committed_for("machine.slice/libpod-zzzz.scope"), false),
        None
    );
}

#[test]
fn concise_label_podman_fixture_unrecognized_today() {
    // The parser recognises no libpod grammar and has no Podman
    // runtime, so a well-formed libpod unit is unrecognized, exactly
    // like a host cgroup: no label, never a wrong ID.
    let id = "a".repeat(64);
    let m = committed_for(&format!("machine.slice/libpod-{id}.scope"));
    assert_eq!(m.container.id, None);
    assert_eq!(m.pod.uid, None);
    assert_eq!(concise_scope_label(&m, false), None);
    assert_eq!(concise_scope_label(&m, true), None);
}

#[test]
fn concise_label_verbose_pod_expands_both_ids() {
    let m = committed_for(&format!("kubepods/burstable/pod{POD_UID}/{DOCKER_ID}"));
    assert_eq!(
        concise_scope_label(&m, true).as_deref(),
        Some(&*format!(
            "pod {POD_UID} / container {DOCKER_ID} (cgroup hint)"
        ))
    );
}

#[test]
fn concise_label_other_runtimes_use_canonical_labels() {
    let containerd = committed_for(&format!("system.slice/cri-containerd-{DOCKER_ID}.scope"));
    assert_eq!(
        concise_scope_label(&containerd, false).as_deref(),
        Some(&*format!(
            "container {} (containerd, cgroup hint)",
            &DOCKER_ID[..12]
        ))
    );
    let crio = committed_for(&format!("system.slice/crio-{DOCKER_ID}.scope"));
    assert_eq!(
        concise_scope_label(&crio, false).as_deref(),
        Some(&*format!(
            "container {} (cri_o, cgroup hint)",
            &DOCKER_ID[..12]
        ))
    );
    // A container hint without a recognized runtime keeps the uniform
    // shape with the canonical "unknown" label.
    let mut unknown = committed_for(&format!("docker/{DOCKER_ID}"));
    unknown.container.runtime = Some(crate::caller_metadata::RuntimeHint::Unknown);
    assert_eq!(
        concise_scope_label(&unknown, false).as_deref(),
        Some(&*format!(
            "container {} (unknown, cgroup hint)",
            &DOCKER_ID[..12]
        ))
    );
    // A missing runtime claim (never produced by the parser) renders
    // the ID with the hint marker but no runtime assertion.
    unknown.container.runtime = None;
    assert_eq!(
        concise_scope_label(&unknown, false).as_deref(),
        Some(&*format!("container {} (cgroup hint)", &DOCKER_ID[..12]))
    );
}

#[test]
fn concise_label_unavailable_samples_yield_none() {
    assert_eq!(concise_scope_label(&CallerMetadata::pending(), false), None);
    assert_eq!(
        concise_scope_label(
            &CallerMetadata::from_refusal(
                scopekit_cgroup::acquire::SampleRefusal::MembershipReadFailed,
                3
            ),
            false
        ),
        None
    );
    // Refused membership (oversize bytes) is unavailable too: the gap
    // line already names it, so the scope label stays silent.
    let oversized = vec![b'x'; crate::caller_metadata::MAX_CGROUP_BYTES + 1];
    let refused = CallerMetadata::sampled(2, 70, 80, &uncommitted_bytes(&oversized));
    assert_eq!(refused.status, MetadataStatus::Unknown);
    assert_eq!(concise_scope_label(&refused, false), None);
    assert_eq!(concise_scope_label(&refused, true), None);
}

#[test]
fn concise_label_stale_and_historical_keep_hints() {
    let healthy = committed_for(&format!("docker/{DOCKER_ID}"));
    let stale = format!(
        "container {} (docker, cgroup hint, stale)",
        &DOCKER_ID[..12]
    );
    let exited = format!(
        "container {} (docker, cgroup hint, exited)",
        &DOCKER_ID[..12]
    );
    assert_eq!(
        concise_scope_label(&healthy.to_stale(), false).as_deref(),
        Some(stale.as_str())
    );
    assert_eq!(
        concise_scope_label(&healthy.to_historical(), false).as_deref(),
        Some(exited.as_str())
    );
    // Pod pairs mark staleness the same way, after the hint marker.
    let pod = committed_for(&format!("kubepods/burstable/pod{POD_UID}/{DOCKER_ID}"));
    assert_eq!(
        concise_scope_label(&pod.to_stale(), false).as_deref(),
        Some(&*format!(
            "pod {} / container {} (cgroup hint, stale)",
            &POD_UID[..8],
            &DOCKER_ID[..12]
        ))
    );
    assert_eq!(
        concise_scope_label(&pod.to_historical(), false).as_deref(),
        Some(&*format!(
            "pod {} / container {} (cgroup hint, exited)",
            &POD_UID[..8],
            &DOCKER_ID[..12]
        ))
    );
}

#[test]
fn concise_label_pod_without_container_names_pod_only() {
    // Defensive: the parser always pairs pod and container hints, but
    // a pod-only value must still render honestly.
    let mut m = committed_for(&format!("kubepods/burstable/pod{POD_UID}/{DOCKER_ID}"));
    m.container.id = None;
    assert_eq!(
        concise_scope_label(&m, false).as_deref(),
        Some(&*format!("pod {} (cgroup hint)", &POD_UID[..8]))
    );
}

#[test]
fn concise_label_delegated_subtree_hint_stays_marked() {
    // Anyone who can create cgroups can produce these shapes: a
    // user-delegated subtree containing kubepods components still
    // parses (innermost selection), so the label must carry the
    // hint marker, never a bare authoritative ID.
    let m = committed_for(&format!(
        "user@1000.service/app.slice/x.scope/kubepods/besteffort/pod{POD_UID}/{DOCKER_ID}"
    ));
    assert_eq!(
        concise_scope_label(&m, false).as_deref(),
        Some(&*format!(
            "pod {} / container {} (cgroup hint)",
            &POD_UID[..8],
            &DOCKER_ID[..12]
        ))
    );
}

#[test]
fn concise_label_pending_and_unknown_with_ids_mark_status() {
    // Defensive: production pending/unknown rows carry no IDs, but a
    // value that somehow has IDs must not print as current.
    let healthy = committed_for(&format!("docker/{DOCKER_ID}"));
    let mut pending = healthy;
    pending.status = MetadataStatus::Pending;
    assert_eq!(
        concise_scope_label(&pending, false).as_deref(),
        Some(&*format!(
            "container {} (docker, cgroup hint, pending)",
            &DOCKER_ID[..12]
        ))
    );
    let mut unknown = healthy;
    unknown.status = MetadataStatus::Unknown;
    assert_eq!(
        concise_scope_label(&unknown, false).as_deref(),
        Some(&*format!(
            "container {} (docker, cgroup hint, unknown)",
            &DOCKER_ID[..12]
        ))
    );
}

#[test]
fn table_budget_is_measured_not_guessed() {
    fn assert_copy<T: Copy>() {}
    assert_copy::<CallerMetadata>();
    let measured = std::mem::size_of::<CallerMetadata>();
    assert_eq!(CALLER_METADATA_SIZE, measured);
    assert_eq!(MAX_CALLER_METADATA_RECORDS, 4096);
    let table = measured * MAX_CALLER_METADATA_RECORDS;
    assert_eq!(table, CALLER_METADATA_TABLE_BYTES);
    assert!(
        table < CALLER_METADATA_TABLE_CEILING,
        "struct table {table} must fit proposed 8 MiB ceiling; live \
             shared-pool admission with old/new overlap stays queued"
    );
}
