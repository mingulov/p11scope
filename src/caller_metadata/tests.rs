//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/caller_metadata.rs

use super::*;

fn membership(path: &str) -> Vec<u8> {
    format!("0::/{path}\n").into_bytes()
}

#[test]
fn parses_exact_docker_cgroupfs_and_systemd_forms() {
    for (path, expected_id) in [
        (format!("docker/{}", "a".repeat(64)), "a".repeat(64)),
        (
            format!("system.slice/docker-{}.scope", "B".repeat(64)),
            "b".repeat(64),
        ),
    ] {
        let parsed = parse_cgroup_membership(&membership(&path));
        assert_eq!(parsed.status, ParseStatus::Recognized);
        let container = parsed.container.expect("container hint");
        assert_eq!(container.runtime, RuntimeHint::Docker);
        assert_eq!(container.id.as_str(), expected_id);
        assert_eq!(parsed.pod, None);
        assert_eq!(container.source, HintSource::CgroupPathPattern);
    }
    let eof_terminated = format!("0::/docker/{}", "a".repeat(64));
    let parsed = parse_cgroup_membership(eof_terminated.as_bytes());
    assert_eq!(parsed.status, ParseStatus::Recognized);
}

#[test]
fn parses_exact_cri_and_kubernetes_forms() {
    let id = "c".repeat(64);
    for (unit, runtime) in [
        (
            format!("cri-containerd-{id}.scope"),
            RuntimeHint::Containerd,
        ),
        (format!("crio-{id}.scope"), RuntimeHint::CriO),
    ] {
        let parsed = parse_cgroup_membership(&membership(&format!("kubepods.slice/{unit}")));
        assert_eq!(parsed.container.unwrap().runtime, runtime);
    }

    let pod = "12345678-1234-abcd-9876-1234567890ab";
    let parsed = parse_cgroup_membership(&membership(&format!("kubepods/burstable/pod{pod}/{id}")));
    assert_eq!(parsed.status, ParseStatus::Recognized);
    assert_eq!(parsed.container.unwrap().runtime, RuntimeHint::Unknown);
    assert_eq!(parsed.pod.unwrap().uid.as_str(), pod);

    let systemd_pod = pod.replace('-', "_");
    let parsed = parse_cgroup_membership(&membership(&format!(
        "kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod{systemd_pod}.slice/cri-containerd-{id}.scope"
    )));
    assert_eq!(parsed.status, ParseStatus::Recognized);
    assert_eq!(parsed.container.unwrap().runtime, RuntimeHint::Containerd);
    assert_eq!(parsed.pod.unwrap().uid.as_str(), pod);
}

#[test]
fn recognizes_every_supported_kubernetes_qos_sequence() {
    let uid = "12345678-1234-abcd-9876-1234567890ab";
    let id = "d".repeat(64);
    for path in [
        format!("kubepods/pod{uid}/{id}"),
        format!("kubepods/burstable/pod{uid}/{id}"),
        format!("kubepods/besteffort/pod{uid}/{id}"),
    ] {
        let parsed = parse_cgroup_membership(&membership(&path));
        assert_eq!(parsed.status, ParseStatus::Recognized, "{path}");
        assert_eq!(parsed.container.unwrap().runtime, RuntimeHint::Unknown);
        assert_eq!(parsed.pod.unwrap().uid.as_str(), uid);
    }

    let systemd_uid = uid.replace('-', "_");
    for (qos_dir, pod_prefix) in [
        (None, "kubepods-pod"),
        (Some("kubepods-burstable.slice"), "kubepods-burstable-pod"),
        (Some("kubepods-besteffort.slice"), "kubepods-besteffort-pod"),
    ] {
        let qos_dir = qos_dir.map(|s| format!("{s}/")).unwrap_or_default();
        let path = format!(
            "kubepods.slice/{qos_dir}{pod_prefix}{systemd_uid}.slice/crio-{}.scope",
            id.to_uppercase()
        );
        let parsed = parse_cgroup_membership(&membership(&path));
        assert_eq!(parsed.status, ParseStatus::Recognized, "{path}");
        assert_eq!(parsed.container.unwrap().runtime, RuntimeHint::CriO);
        assert_eq!(parsed.pod.unwrap().uid.as_str(), uid);
    }
}

#[test]
fn recognizes_exact_kubelet_systemd_stem_for_all_qos_levels() {
    let uid = "12345678-1234-abcd-9876-1234567890ab";
    let id = "d".repeat(64);
    let systemd_uid = uid.replace('-', "_");
    for qos in [None, Some("burstable"), Some("besteffort")] {
        let qos_unit = qos
            .map(|qos| format!("kubelet-kubepods-{qos}.slice/"))
            .unwrap_or_default();
        let qos_pod = qos.map(|qos| format!("-{qos}")).unwrap_or_default();
        let path = format!(
            "kubelet.slice/kubelet-kubepods.slice/{qos_unit}kubelet-kubepods{qos_pod}-pod{systemd_uid}.slice/cri-containerd-{id}.scope"
        );
        let parsed = parse_cgroup_membership(&membership(&path));
        assert_eq!(
            parsed.pod.map(|pod| pod.uid.as_str().to_owned()),
            Some(uid.to_owned()),
            "{path}"
        );
        assert_eq!(parsed.container.unwrap().runtime, RuntimeHint::Containerd);
    }
}

#[test]
fn binds_kind_pod_nested_under_its_node_container_on_the_host() {
    // Host view of a kind pod process: the node's docker scope prefixes
    // the in-node kubelet.slice path. The parser must bind the inner
    // pod/container pair, never the outer node container. Shape pinned
    // from a live Fedora kind cell (host inventory, two pods).
    let node = "a".repeat(64);
    let id = "b".repeat(64);
    let uid = "12345678-1234-abcd-9876-1234567890ab";
    let systemd_uid = uid.replace('-', "_");
    for qos in [None, Some("burstable"), Some("besteffort")] {
        let qos_unit = qos
            .map(|qos| format!("kubelet-kubepods-{qos}.slice/"))
            .unwrap_or_default();
        let qos_pod = qos.map(|qos| format!("-{qos}")).unwrap_or_default();
        let path = format!(
            "system.slice/docker-{node}.scope/kubelet.slice/kubelet-kubepods.slice/{qos_unit}kubelet-kubepods{qos_pod}-pod{systemd_uid}.slice/cri-containerd-{id}.scope"
        );
        let parsed = parse_cgroup_membership(&membership(&path));
        assert_eq!(parsed.status, ParseStatus::Recognized, "{path}");
        assert_eq!(
            parsed.pod.map(|pod| pod.uid.as_str().to_owned()),
            Some(uid.to_owned()),
            "{path}"
        );
        let container = parsed.container.expect("inner container hint");
        assert_eq!(container.id.as_str(), id, "{path}");
        assert_eq!(container.runtime, RuntimeHint::Containerd, "{path}");
    }
    // Failure twin: the same nesting with a dash-form pod UID (not the
    // fixed underscore form) yields no pod hint; the inner container
    // unit still stands alone.
    let bad_path = format!(
        "system.slice/docker-{node}.scope/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-pod{uid}.slice/cri-containerd-{id}.scope"
    );
    let parsed = parse_cgroup_membership(&membership(&bad_path));
    assert_eq!(parsed.pod, None, "{bad_path}");
    assert_eq!(
        parsed.container.unwrap().id.as_str(),
        id,
        "independent exact runtime hint remains finite"
    );
}

#[test]
fn mismatched_kubelet_roots_qos_or_stems_never_create_pod_hints() {
    let uid = "12345678_1234_abcd_9876_1234567890ab";
    let id = "d".repeat(64);
    for path in [
        format!("kubelet-kubepods.slice/kubelet-kubepods-pod{uid}.slice/cri-containerd-{id}.scope"),
        format!(
            "other.slice/kubelet-kubepods.slice/kubelet-kubepods-pod{uid}.slice/cri-containerd-{id}.scope"
        ),
        format!(
            "kubelet.slice/kubelet-kubepods.slice/kubepods-pod{uid}.slice/cri-containerd-{id}.scope"
        ),
        format!(
            "kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/kubelet-kubepods-besteffort-pod{uid}.slice/cri-containerd-{id}.scope"
        ),
        format!("kubepods.slice/kubelet-kubepods-pod{uid}.slice/cri-containerd-{id}.scope"),
        format!(
            "kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-pod12345678-1234-abcd-9876-1234567890ab.slice/cri-containerd-{id}.scope"
        ),
    ] {
        let parsed = parse_cgroup_membership(&membership(&path));
        assert_eq!(parsed.pod, None, "{path}");
        assert_eq!(
            parsed.container.unwrap().id.as_str(),
            id,
            "independent exact runtime hint remains finite"
        );
    }
}

#[test]
fn unknown_is_not_reported_as_outside_container() {
    let parsed = parse_cgroup_membership(&membership("user.slice/workload"));
    assert_eq!(parsed.status, ParseStatus::Unrecognized);
    assert_eq!(parsed.reason, Some(ParseReason::Unrecognized));
    assert_eq!(parsed.container, None);
    assert_eq!(parsed.pod, None);
}

#[test]
fn rejects_near_misses_and_unsafe_or_unbounded_inputs() {
    let id = "a".repeat(64);
    for path in [
        format!("docker/{}", &id[..12]),
        format!("prefix-docker-{id}.scope"),
        format!("docker/{id}x"),
        format!("docker/../{id}"),
        format!("docker//{id}"),
        format!("docker/{id}/."),
        format!("docker/{id}\\x2"),
    ] {
        let mut bytes = membership(&path);
        if path.contains("../") || path.ends_with("/.") {
            assert_eq!(parse_cgroup_membership(&bytes).status, ParseStatus::Refused);
        } else if path.contains("\\x2") {
            assert_eq!(
                parse_cgroup_membership(&bytes).reason,
                Some(ParseReason::MalformedEscape)
            );
        } else {
            assert_ne!(
                parse_cgroup_membership(&bytes).status,
                ParseStatus::Recognized,
                "unexpected recognition for {path:?}"
            );
        }
        bytes.fill(0);
    }

    assert_eq!(
        parse_cgroup_membership(&vec![b'x'; MAX_CGROUP_BYTES + 1]).reason,
        Some(ParseReason::ByteLimit)
    );
    let rows = (0..MAX_CGROUP_ROWS + 1)
        .map(|i| format!("{}:cpu:/x\n", i + 1))
        .collect::<String>();
    assert_eq!(
        parse_cgroup_membership(rows.as_bytes()).reason,
        Some(ParseReason::RowLimit)
    );
    let boundary_rows = std::iter::once("0::/known\n".to_owned())
        .chain((1..MAX_CGROUP_ROWS).map(|i| format!("{i}:cpu:/legacy\n")))
        .collect::<String>();
    assert_eq!(
        parse_cgroup_membership(boundary_rows.as_bytes()).reason,
        Some(ParseReason::HierarchyUnsupported)
    );

    let too_deep = format!("{}/docker/{id}", vec!["a"; MAX_PATH_COMPONENTS].join("/"));
    assert_eq!(
        parse_cgroup_membership(&membership(&too_deep)).reason,
        Some(ParseReason::ComponentLimit)
    );
    let too_long = format!("{}/docker/{id}", "a".repeat(MAX_COMPONENT_BYTES + 1));
    assert_eq!(
        parse_cgroup_membership(&membership(&too_long)).reason,
        Some(ParseReason::ComponentTooLong)
    );
    let boundary_path = format!(
        "{}/docker/{id}",
        vec!["a"; MAX_PATH_COMPONENTS - 2].join("/")
    );
    assert_eq!(
        parse_cgroup_membership(&membership(&boundary_path)).status,
        ParseStatus::Recognized
    );
    let max_component_path = format!("{}/docker/{id}", "a".repeat(MAX_COMPONENT_BYTES));
    assert_eq!(
        parse_cgroup_membership(&membership(&max_component_path)).status,
        ParseStatus::Recognized
    );
    assert_eq!(
        parse_cgroup_membership(b"0::/docker/a\x01\n").reason,
        Some(ParseReason::Malformed)
    );
    assert_eq!(
        parse_cgroup_membership(b"0::/docker/a\n\n").reason,
        Some(ParseReason::Malformed)
    );
}

#[test]
fn rejects_pod_near_misses_and_malformed_uid_shapes() {
    let id = "e".repeat(64);
    for (path, has_container) in [
        (
            format!("kubepods/pod12345678-1234-abcd-987-1234567890ab/{id}"),
            false,
        ),
        (
            format!("kubepods/notburstable/pod12345678-1234-abcd-9876-1234567890ab/{id}"),
            false,
        ),
        (
            format!(
                "kubepods/pod12345678-1234-abcd-9876-1234567890ac/{}/tail",
                "f".repeat(63)
            ),
            false,
        ),
        (
            format!(
                "kubepods.slice/kubepods.slice-pod12345678_1234_abcd_9876_1234567890ab.slice/unknown-{id}.scope"
            ),
            false,
        ),
        (
            format!(
                "kubepods.slice/kubepods-pod12345678-1234-abcd-9876-1234567890ab.slice/cri-containerd-{id}.scope"
            ),
            true,
        ),
    ] {
        let parsed = parse_cgroup_membership(&membership(&path));
        assert_eq!(parsed.pod, None);
        assert_eq!(parsed.container.is_some(), has_container, "{path}");
    }
}

#[test]
fn refuses_unsupported_ambiguous_and_malformed_membership() {
    assert_eq!(
        parse_cgroup_membership(b"2:cpu:/legacy\n").reason,
        Some(ParseReason::HierarchyUnsupported)
    );
    assert_eq!(
        parse_cgroup_membership(b"0::/a\n2:cpu:/legacy\n").reason,
        Some(ParseReason::HierarchyUnsupported)
    );
    assert_eq!(
        parse_cgroup_membership(b"0::/a\n0::/b\n").reason,
        Some(ParseReason::MembershipAmbiguous)
    );
    assert_eq!(
        parse_cgroup_membership(b"0::relative\n").reason,
        Some(ParseReason::Malformed)
    );
    assert_eq!(
        parse_cgroup_membership(b"0::/a\0b\n").reason,
        Some(ParseReason::Malformed)
    );
    assert_eq!(
        parse_cgroup_membership(b"00:cpu:/legacy\n").reason,
        Some(ParseReason::Malformed)
    );
    assert_eq!(
        parse_cgroup_membership(b"2:cpu,,:/legacy\n").reason,
        Some(ParseReason::Malformed)
    );
}

#[test]
fn selects_innermost_context_and_refuses_conflicting_pods() {
    let outer = "a".repeat(64);
    let inner = "b".repeat(64);
    let parsed = parse_cgroup_membership(&membership(&format!("docker/{outer}/docker/{inner}")));
    assert_eq!(parsed.container.unwrap().id.as_str(), inner);

    let p1 = "12345678-1234-abcd-9876-1234567890ab";
    let p2 = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let parsed = parse_cgroup_membership(&membership(&format!(
        "kubepods/pod{p1}/{outer}/kubepods/pod{p2}/{inner}"
    )));
    assert_eq!(parsed.status, ParseStatus::Refused);
    assert_eq!(parsed.reason, Some(ParseReason::AmbiguousPattern));
}

// Hostile-input regressions: malformed membership bytes refuse with a
// named reason and carry no hints; recognized hints are verbatim
// substrings of the input. Fixed seed recorded so failures reproduce.
const HOSTILE_CGROUP_SEED: u64 = 0xC2E1_F00D_0000_0005;
const HOSTILE_MUTATIONS: usize = 2000;

fn hostile_xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

#[test]
fn cgroup_membership_bounds_are_exact() {
    // Recognized docker form keeps its exact id.
    let id = "a".repeat(64);
    let parsed = parse_cgroup_membership(&membership(&format!("docker/{id}")));
    assert_eq!(parsed.status, ParseStatus::Recognized);
    assert_eq!(
        parsed.container.map(|hint| hint.id.as_str().to_string()),
        Some(id)
    );
    // The byte limit refuses one past the cap and accepts the cap itself
    // when the content is otherwise a valid unrecognized membership.
    let filler = "x".repeat(MAX_CGROUP_BYTES - "0::/\n".len());
    let at_cap = membership(&filler);
    assert_eq!(at_cap.len(), MAX_CGROUP_BYTES);
    assert_ne!(
        parse_cgroup_membership(&at_cap).reason,
        Some(ParseReason::ByteLimit)
    );
    let mut over_cap = at_cap.clone();
    over_cap.push(b'x');
    assert_eq!(
        parse_cgroup_membership(&over_cap).reason,
        Some(ParseReason::ByteLimit)
    );
    assert_eq!(
        parse_cgroup_membership(&over_cap).status,
        ParseStatus::Refused
    );
    // Row limit: 32 well-formed rows parse, the 33rd refuses.
    let mut rows = String::from("0::/\n");
    for n in 1..=31 {
        rows.push_str(&format!("{n}:cpu:/\n"));
    }
    assert_ne!(
        parse_cgroup_membership(rows.as_bytes()).reason,
        Some(ParseReason::RowLimit)
    );
    rows.push_str("32:cpu:/\n");
    assert_eq!(rows.lines().count(), MAX_CGROUP_ROWS + 1);
    assert_eq!(
        parse_cgroup_membership(rows.as_bytes()).reason,
        Some(ParseReason::RowLimit)
    );
    // Structural refusals name their reason and carry no hints.
    for (input, reason) in [
        (b"".as_slice(), ParseReason::Malformed),
        (b"0::/\n\n", ParseReason::Malformed),
        (b"0::/\x00\n", ParseReason::Malformed),
        (b"0::/\x07\n", ParseReason::Malformed),
        (b"0::/\x7f\n", ParseReason::Malformed),
        (b"1:cpu:/\n", ParseReason::HierarchyUnsupported),
        (b"1::/\n", ParseReason::Malformed),
        (b"0::/a\n0::/b\n", ParseReason::MembershipAmbiguous),
        (b"00::/\n", ParseReason::Malformed),
        (b"x::/\n", ParseReason::Malformed),
        (b"0::/a:b\n", ParseReason::Malformed),
        (b"0::no-leading-slash\n", ParseReason::Malformed),
    ] {
        let parsed = parse_cgroup_membership(input);
        assert_eq!(parsed.status, ParseStatus::Refused, "input {input:?}");
        assert_eq!(parsed.reason, Some(reason), "input {input:?}");
        assert!(
            parsed.container.is_none() && parsed.pod.is_none(),
            "input {input:?}"
        );
    }
}

#[test]
fn cgroup_mutations_refuse_or_attribute_only_present_ids() {
    let seeds: &[Vec<u8>] = &[
        membership(&format!("docker/{}", "b".repeat(64))),
        membership(
            "kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podc0ffee11_2222_3333_4444_555566667777.slice/docker-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc.scope",
        ),
        membership("user.slice/user-1000.slice/session-3.scope"),
        b"0::/\n".to_vec(),
        "0::/sys\\x2dfs/cgroup\n".as_bytes().to_vec(),
    ];
    let mut rng = HOSTILE_CGROUP_SEED;
    let mut refused = 0usize;
    let mut accepted = 0usize;
    for iteration in 0..HOSTILE_MUTATIONS {
        let seed = &seeds[(hostile_xorshift(&mut rng) % seeds.len() as u64) as usize];
        let flips = 1 + (hostile_xorshift(&mut rng) % 8) as usize;
        let mut candidate = seed.clone();
        // Occasionally grow or shrink the input as well as flip bytes.
        match hostile_xorshift(&mut rng) % 4 {
            0 => candidate
                .truncate((hostile_xorshift(&mut rng) % (candidate.len() + 1) as u64) as usize),
            1 => candidate.extend(std::iter::repeat_n(
                (hostile_xorshift(&mut rng) % 256) as u8,
                (hostile_xorshift(&mut rng) % 64) as usize,
            )),
            _ => {}
        }
        if candidate.is_empty() {
            candidate.push(b'\n');
        }
        for _ in 0..flips {
            let offset = (hostile_xorshift(&mut rng) % candidate.len() as u64) as usize;
            candidate[offset] = (hostile_xorshift(&mut rng) % 256) as u8;
        }
        let parsed = parse_cgroup_membership(&candidate);
        match parsed.status {
            ParseStatus::Refused => {
                refused += 1;
                assert!(
                    parsed.reason.is_some(),
                    "mutation {iteration}: refusal without a reason"
                );
                assert!(
                    parsed.container.is_none() && parsed.pod.is_none(),
                    "mutation {iteration}: refusal carries hints"
                );
            }
            ParseStatus::Unrecognized => {
                accepted += 1;
                assert_eq!(parsed.reason, Some(ParseReason::Unrecognized));
                assert!(parsed.container.is_none() && parsed.pod.is_none());
            }
            ParseStatus::Recognized => {
                accepted += 1;
                // No false attribution: every hint id is present in the
                // input modulo the parser's two canonicalizations
                // (systemd `_` for `-`, ASCII lowercasing), so the
                // candidate is normalized the same way before searching.
                let normalized: Vec<u8> = candidate
                    .iter()
                    .map(|byte| {
                        if *byte == b'_' {
                            b'-'
                        } else {
                            byte.to_ascii_lowercase()
                        }
                    })
                    .collect();
                if let Some(hint) = parsed.container {
                    let id = hint.id.as_str().as_bytes();
                    let present = id.len() <= normalized.len()
                        && normalized.windows(id.len()).any(|window| window == id);
                    assert!(present, "mutation {iteration}: container id not in input");
                }
                if let Some(hint) = parsed.pod {
                    let uid = hint.uid.as_str().as_bytes();
                    let present = uid.len() <= normalized.len()
                        && normalized.windows(uid.len()).any(|window| window == uid);
                    assert!(present, "mutation {iteration}: pod uid not in input");
                }
            }
        }
    }
    assert_eq!(refused + accepted, HOSTILE_MUTATIONS);
    assert!(
        refused > 0 && accepted > 0,
        "both outcomes must occur (refused {refused}, accepted {accepted})"
    );
}

#[test]
fn launcher_systemd_unit_parses_v2_and_user_manager() {
    assert_eq!(
        systemd_unit_from_cgroup_text("0::/system.slice/backup.service\n").as_deref(),
        Some("backup.service")
    );
    assert_eq!(
        systemd_unit_from_cgroup_text(
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-gated.scope\n"
        )
        .as_deref(),
        Some("app-gated.scope")
    );
    // The `0:` line alone carries the path: a v1-only file has no unit.
    assert_eq!(
        systemd_unit_from_cgroup_text(
            "11:memory:/system.slice/backup.service\n1:name=systemd:/system.slice/backup.service\n"
        )
        .as_deref(),
        None
    );
    // The user manager itself lives under init.scope.
    assert!(
        is_user_manager_cgroup_text(
            "0::/user.slice/user-1000.slice/user@1000.service/init.scope\n"
        ),
        "user@<uid>.service/init.scope is the user manager"
    );
    assert!(!is_user_manager_cgroup_text(
        "0::/user.slice/user-1000.slice/user@notauid.service/init.scope\n"
    ));
    assert!(!is_user_manager_cgroup_text(
        "0::/system.slice/backup.service\n"
    ));
    assert!(!is_user_manager_cgroup_text(
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope\n"
    ));
    // No unit when the path carries none.
    assert_eq!(systemd_unit_from_cgroup_text("0::/\n").as_deref(), None);
    assert_eq!(systemd_unit_from_cgroup_text("").as_deref(), None);
}

#[test]
fn launcher_systemd_unit_follows_the_first_component_rule() {
    // systemd `cg_path_get_unit`: skip leading slices and take the
    // first component — never the leafmost — with `_` unescaping,
    // ` (deleted)` truncation and no v1 fallback.
    assert_eq!(
        systemd_unit_from_cgroup_text("0::/docker-abc.scope/backup.service\n").as_deref(),
        Some("docker-abc.scope")
    );
    assert_eq!(
        systemd_unit_from_cgroup_text("0::/user.slice\n").as_deref(),
        None
    );
    assert_eq!(
        systemd_unit_from_cgroup_text("0::/system.slice/foo.service (deleted)\n").as_deref(),
        Some("foo.service")
    );
    assert_eq!(
        systemd_unit_from_cgroup_text("0::/system.slice/_foo.service\n").as_deref(),
        Some("foo.service")
    );
    // Outside the cgroup namespace: refused, never parsed.
    assert_eq!(
        systemd_unit_from_cgroup_text("0::/../system.slice/evil.service\n").as_deref(),
        None
    );
}

#[test]
fn launcher_systemd_unit_inside_user_manager_uses_the_user_unit() {
    // Inside a user@<uid>.service subtree the unit is the first
    // unit after the user manager (the `sd_pid_get_user_unit`
    // rule), so a delegated leaf cannot rename the caller.
    assert_eq!(
            systemd_unit_from_cgroup_text(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/evil.service/backup.service\n"
            )
            .as_deref(),
            Some("evil.service")
        );
    // Nothing after the user manager: no user unit.
    assert_eq!(
        systemd_unit_from_cgroup_text("0::/user.slice/user-1000.slice/user@1000.service\n")
            .as_deref(),
        None
    );
    // The existing app-scope shape keeps working through the user rule.
    assert_eq!(
        systemd_unit_from_cgroup_text(
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-gated.scope\n"
        )
        .as_deref(),
        Some("app-gated.scope")
    );
}

#[test]
fn launcher_systemd_unit_anchors_the_user_rule_after_leading_slices() {
    // systemd `skip_user_prefix`: `user@N.service` anchors the user
    // rule only as the first non-slice component. A mid-path
    // occurrence sits in a delegated subtree its owner chose, so the
    // system first-unit rule applies instead.
    assert_eq!(
        systemd_unit_from_cgroup_text(
            "0::/system.slice/docker-abc.scope/user@0.service/sshd.service\n"
        )
        .as_deref(),
        Some("docker-abc.scope")
    );
    assert_eq!(
            systemd_unit_from_cgroup_text(
                "0::/machine.slice/systemd-nspawn@c1.service/payload/user.slice/user-1000.slice/user@1000.service/app.slice/backup.service\n"
            )
            .as_deref(),
            Some("systemd-nspawn@c1.service")
        );
    // A genuinely anchored manager still takes the user rule.
    assert_eq!(
        systemd_unit_from_cgroup_text(
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/backup.service\n"
        )
        .as_deref(),
        Some("backup.service")
    );
    // The user-manager *classification* keeps its anywhere tail: it
    // can only hide a link, never invent one.
    assert!(is_user_manager_cgroup_text(
        "0::/machine.slice/systemd-nspawn@c1.service/payload/user.slice/user-1000.slice/user@1000.service/init.scope\n"
    ));
}

#[test]
fn launcher_systemd_unit_rejects_names_systemd_rejects() {
    // systemd `unit_name_is_valid`: the walked names keep the valid
    // charset, fewer than 256 bytes, and the `@` rules (slices are
    // `PLAIN`, units `PLAIN|INSTANCE`, so templates never qualify).
    assert_eq!(
        systemd_unit_from_cgroup_text("0::/system.slice/foo bar.service\n").as_deref(),
        None
    );
    assert_eq!(
        systemd_unit_from_cgroup_text("0::/foo@bar.slice/x.service\n").as_deref(),
        None
    );
    assert_eq!(
        systemd_unit_from_cgroup_text("0::/system.slice/foo@.service\n").as_deref(),
        None
    );
    assert_eq!(
        systemd_unit_from_cgroup_text("0::/system.slice/@x.service\n").as_deref(),
        None
    );
    // Positive controls: instances and `@`-free names still qualify.
    assert_eq!(
        systemd_unit_from_cgroup_text("0::/system.slice/getty@tty1.service\n").as_deref(),
        Some("getty@tty1.service")
    );
    assert_eq!(
        systemd_unit_from_cgroup_text("0::/system.slice/foo-bar_baz.service\n").as_deref(),
        Some("foo-bar_baz.service")
    );
    // The 256-byte bound (`UNIT_NAME_MAX`), pinned directly: path
    // validation already caps components at 255 bytes.
    assert!(is_unit_name(&format!("{}.service", "a".repeat(247))));
    assert!(!is_unit_name(&format!("{}.service", "a".repeat(248))));
}

const WORKLOAD_POD_UID: &str = "12345678-1234-abcd-9876-1234567890ab";

fn workload_id(fill: char) -> String {
    std::iter::repeat_n(fill, 64).collect()
}

#[test]
fn workload_label_names_k8s_systemd_pod_and_container_for_all_qos() {
    let uid = WORKLOAD_POD_UID;
    let systemd_uid = uid.replace('-', "_");
    let id = workload_id('c');
    let expected = format!("pod {uid} / container {id}");
    for (qos_dir, pod_prefix) in [
        ("", "kubepods-pod"),
        ("kubepods-burstable.slice/", "kubepods-burstable-pod"),
        ("kubepods-besteffort.slice/", "kubepods-besteffort-pod"),
    ] {
        for unit in [
            format!("cri-containerd-{id}.scope"),
            format!("docker-{id}.scope"),
            format!("crio-{id}.scope"),
        ] {
            let path = format!("kubepods.slice/{qos_dir}{pod_prefix}{systemd_uid}.slice/{unit}");
            assert_eq!(workload_label_for_cgroup_path(&path), expected, "{path}");
        }
    }
    // Uppercase hex normalizes to canonical lowercase.
    let upper = workload_id('C');
    let path = format!(
        "kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod{}.slice/cri-containerd-{upper}.scope",
        systemd_uid.to_uppercase(),
    );
    assert_eq!(workload_label_for_cgroup_path(&path), expected, "{path}");
}

#[test]
fn workload_label_names_k8s_cgroupfs_pod_and_container_for_all_qos() {
    let uid = WORKLOAD_POD_UID;
    let id = workload_id('d');
    let expected = format!("pod {uid} / container {id}");
    for qos in ["", "burstable/", "besteffort/"] {
        let path = format!("kubepods/{qos}pod{uid}/{id}");
        assert_eq!(workload_label_for_cgroup_path(&path), expected, "{path}");
    }
}

#[test]
fn workload_label_names_kubelet_stem_pod_and_container() {
    let uid = WORKLOAD_POD_UID;
    let systemd_uid = uid.replace('-', "_");
    let id = workload_id('b');
    let path = format!(
        "kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/kubelet-kubepods-burstable-pod{systemd_uid}.slice/cri-containerd-{id}.scope"
    );
    assert_eq!(
        workload_label_for_cgroup_path(&path),
        format!("pod {uid} / container {id}"),
        "{path}"
    );
}

#[test]
fn workload_label_binds_inner_pod_under_node_container_on_host() {
    // Host view of a kind pod: the node container scope prefixes
    // the in-node path; the inner pod/container pair wins.
    let node = workload_id('a');
    let id = workload_id('b');
    let uid = WORKLOAD_POD_UID;
    let systemd_uid = uid.replace('-', "_");
    let path = format!(
        "system.slice/docker-{node}.scope/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/kubelet-kubepods-burstable-pod{systemd_uid}.slice/cri-containerd-{id}.scope"
    );
    assert_eq!(
        workload_label_for_cgroup_path(&path),
        format!("pod {uid} / container {id}"),
        "{path}"
    );
}

#[test]
fn workload_label_names_docker_cgroupfs_and_systemd_ids() {
    let id = workload_id('a');
    assert_eq!(
        workload_label_for_cgroup_path(&format!("docker/{id}")),
        format!("container {id} (docker)")
    );
    let upper = workload_id('B');
    assert_eq!(
        workload_label_for_cgroup_path(&format!("system.slice/docker-{upper}.scope")),
        format!("container {} (docker)", upper.to_lowercase())
    );
}

#[test]
fn workload_label_names_podman_systemd_and_cgroupfs_ids() {
    let id = workload_id('e');
    // systemd driver: the process cgroup sits below the scope unit.
    assert_eq!(
        workload_label_for_cgroup_path(&format!("machine.slice/libpod-{id}.scope/container")),
        format!("container {id} (podman)")
    );
    // A process directly in the scope unit.
    assert_eq!(
        workload_label_for_cgroup_path(&format!("machine.slice/libpod-{id}.scope")),
        format!("container {id} (podman)")
    );
    // cgroupfs driver pair.
    assert_eq!(
        workload_label_for_cgroup_path(&format!("libpod_parent/libpod-{id}")),
        format!("container {id} (podman)")
    );
}

#[test]
fn workload_label_names_systemd_unit_paths() {
    assert_eq!(
        workload_label_for_cgroup_path("system.slice/app.service"),
        "app.service"
    );
    assert_eq!(
        workload_label_for_cgroup_path("system.slice/docker.service"),
        "docker.service"
    );
    assert_eq!(
        workload_label_for_cgroup_path("user.slice/user-1000.slice/user@1000.service/app.service"),
        "app.service"
    );
}

#[test]
fn workload_label_prefers_container_over_unit_name() {
    // A container unit is a valid systemd unit name too; the
    // container reading wins.
    let id = workload_id('f');
    assert_eq!(
        workload_label_for_cgroup_path(&format!("system.slice/docker-{id}.scope")),
        format!("container {id} (docker)")
    );
    let uid = WORKLOAD_POD_UID;
    let systemd_uid = uid.replace('-', "_");
    assert_eq!(
        workload_label_for_cgroup_path(&format!(
            "kubepods.slice/kubepods-pod{systemd_uid}.slice/crio-{id}.scope"
        )),
        format!("pod {uid} / container {id}")
    );
}

#[test]
fn workload_label_keeps_unknown_shapes_verbatim() {
    for path in [
        "kubepods.slice/pod-123.slice",
        "kubepods.slice/kubepods-burstable.slice",
        "foo/bar/baz",
        "p11scope-run-0123456789abcdef/workers/a",
        "system.slice",
        "",
    ] {
        assert_eq!(workload_label_for_cgroup_path(path), path, "{path:?}");
    }
}

#[test]
fn workload_label_keeps_control_characters_verbatim() {
    // A newline or carriage return in a component must not
    // re-split the synthetic membership line into a unit reading:
    // fail closed to raw.
    for path in [
        "system.slice/x.service\nevil",
        "system.slice/x.service\revil",
        "system.slice/x\x7f.service",
    ] {
        assert_eq!(workload_label_for_cgroup_path(path), path, "{path:?}");
    }
}

#[test]
fn workload_label_prefers_inner_podman_under_docker_runtime() {
    // Mixed-runtime nesting, docker outer: the inner Podman
    // container is the workload, not the outer Docker scope.
    let outer = workload_id('a');
    let inner = workload_id('b');
    let path = format!("system.slice/docker-{outer}.scope/libpod-{inner}.scope/container");
    assert_eq!(
        workload_label_for_cgroup_path(&path),
        format!("container {inner} (podman)"),
        "{path}"
    );
}

#[test]
fn workload_label_prefers_inner_docker_under_podman_runtime() {
    // Mirror twin: libpod outer, docker inner — the inner
    // container wins by position either way.
    let outer = workload_id('a');
    let inner = workload_id('b');
    let path = format!("machine.slice/libpod-{outer}.scope/docker-{inner}.scope");
    assert_eq!(
        workload_label_for_cgroup_path(&path),
        format!("container {inner} (docker)"),
        "{path}"
    );
}

#[test]
fn workload_label_ignores_repeated_id_in_trailing_unit() {
    // Repeated-ID twin: a trailing non-container unit reusing the
    // outer Docker id must not move the shared position past the
    // inner Podman scope.
    let outer = workload_id('a');
    let inner = workload_id('b');
    let prefix = format!("system.slice/docker-{outer}.scope/libpod-{inner}.scope");
    assert_eq!(
        workload_label_for_cgroup_path(&prefix),
        format!("container {inner} (podman)"),
        "{prefix}"
    );
    let path = format!("{prefix}/job-{outer}.service");
    assert_eq!(
        workload_label_for_cgroup_path(&path),
        format!("container {inner} (podman)"),
        "{path}"
    );
}

#[test]
fn workload_label_prefers_inner_podman_for_shared_container_id() {
    // Same-ID twin: docker outer and libpod inner share one id;
    // the innermost runtime component (libpod) wins.
    let id = workload_id('a');
    let path = format!("system.slice/docker-{id}.scope/libpod-{id}.scope/container");
    assert_eq!(
        workload_label_for_cgroup_path(&path),
        format!("container {id} (podman)"),
        "{path}"
    );
}
