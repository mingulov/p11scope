//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/regroup/tests/apply_loop.rs

use super::*;

#[test]
fn apply_stale_span_text_refuses() {
    // A span whose bytes do not name the field refuses before any
    // insert; the tree is restored byte for byte.
    let tree = fixture_tree(
        "apply-stale-span",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
        ],
    );
    let before = tree_bytes(&tree);
    // Point the `ta` diagnostic at the `tb` bytes.
    let (start, end, line, col) = locate(USER_BASE, "tb", 0);
    let call1 = format!(
        "{}\n",
        compiler_message(
            Some("E0609"),
            "error",
            "no field `ta` on type `&Engine`",
            vec![primary_span("src/user.rs", start, end, line, col)],
        )
    );
    let cargo = fake_cargo("apply-stale-span", &[call1]);
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(!report.ok, "want refusal");
    let record = report
        .records
        .iter()
        .find(|record| record.kind == "stale_span")
        .unwrap_or_else(|| {
            panic!(
                "{}",
                serde_json::to_string_pretty(&report.records).expect("json")
            )
        });
    // The record names the span's file and position exactly.
    assert_eq!(record.file.as_deref(), Some("src/user.rs"));
    assert_eq!(record.line, Some(line));
    assert_eq!(record.column, Some(col));
    for (rel, content) in &before {
        assert_eq!(
            &std::fs::read_to_string(tree.join(rel)).expect("read"),
            content,
            "{rel} restored"
        );
    }
}

#[test]
fn apply_stale_span_range_refuses() {
    // An inverted span refuses at the range check (classification
    // does not validate ranges); the tree is restored.
    let tree = fixture_tree(
        "apply-stale-range",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
        ],
    );
    let before = tree_bytes(&tree);
    let (start, end, line, col) = locate(USER_BASE, "ta", 0);
    let call1 = format!(
        "{}\n",
        compiler_message(
            Some("E0609"),
            "error",
            "no field `ta` on type `&Engine`",
            vec![primary_span("src/user.rs", end, start, line, col)],
        )
    );
    let cargo = fake_cargo("apply-stale-range", &[call1]);
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "stale_span"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    for (rel, content) in &before {
        assert_eq!(
            &std::fs::read_to_string(tree.join(rel)).expect("read"),
            content,
            "{rel} restored"
        );
    }
}

#[test]
fn apply_span_opaque_refuses() {
    // A span naming the field inside a string literal refuses: the
    // compiler never emits spans at non-code, so this is a corrupt
    // or adversarial diagnostic, never a site.
    let user = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nuse crate::engine::Engine;\npub fn run(engine: &Engine) -> u32 {\n    let _ = \"engine.ta\";\n    engine.ta\n}\n";
    let tree = fixture_tree(
        "apply-span-opaque",
        &[
            (
                "spec.toml",
                &spec_guard("src/engine/trace.rs", "src/user.rs", 5, "keep"),
            ),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", user),
        ],
    );
    let before = tree_bytes(&tree);
    // Point at the `.ta` inside the string literal.
    let (start, end, line, col) = locate(user, "\"engine.ta\"", 0);
    let call1 = format!(
        "{}\n",
        compiler_message(
            Some("E0609"),
            "error",
            "no field `ta` on type `&Engine`",
            vec![primary_span(
                "src/user.rs",
                start + 8,
                end - 1,
                line,
                col + 8
            )],
        )
    );
    let cargo = fake_cargo("apply-span-opaque", &[call1]);
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "span_opaque"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    for (rel, content) in &before {
        assert_eq!(
            &std::fs::read_to_string(tree.join(rel)).expect("read"),
            content,
            "{rel} restored"
        );
    }
}

#[test]
fn apply_span_not_member_refuses() {
    // A span naming the field but not as a member access refuses.
    let user = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nuse crate::engine::Engine;\npub fn run(engine: &Engine) -> u32 {\n    let tata = 1;\n    engine.ta + tata\n}\n";
    let tree = fixture_tree(
        "apply-not-member",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", user),
        ],
    );
    let before = tree_bytes(&tree);
    // Point at the second `ta` of `tata` (preceded by `t`).
    let (start, end, line, col) = locate(user, "tata", 0);
    let call1 = format!(
        "{}\n",
        compiler_message(
            Some("E0609"),
            "error",
            "no field `ta` on type `&Engine`",
            vec![primary_span("src/user.rs", start + 2, end, line, col + 2)],
        )
    );
    let cargo = fake_cargo("apply-not-member", &[call1]);
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "span_not_member"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    for (rel, content) in &before {
        assert_eq!(
            &std::fs::read_to_string(tree.join(rel)).expect("read"),
            content,
            "{rel} restored"
        );
    }
}

#[test]
fn apply_span_traversal_refuses() {
    // `src/../../outside.rs` must not resolve: foreign-span
    // refusal, outside bytes untouched, tree restored.
    let tree = fixture_tree(
        "apply-traversal",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
        ],
    );
    let outside_root = fixture_tree("apply-traversal-out", &[("outside.rs", "x.ta + y\n")]);
    let before = tree_bytes(&tree);
    let before_outside = std::fs::read_to_string(outside_root.join("outside.rs")).expect("read");
    let call1 = format!(
        "{}\n",
        compiler_message(
            Some("E0609"),
            "error",
            "no field `ta` on type `&Engine`",
            vec![primary_span(
                "src/../../apply-traversal-out/outside.rs",
                2,
                4,
                1,
                3
            )],
        )
    );
    let cargo = fake_cargo("apply-traversal", &[call1]);
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "foreign_span"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert_eq!(
        std::fs::read_to_string(outside_root.join("outside.rs")).expect("read"),
        before_outside,
        "outside.rs untouched"
    );
    for (rel, content) in &before {
        assert_eq!(
            &std::fs::read_to_string(tree.join(rel)).expect("read"),
            content,
            "{rel} restored"
        );
    }
}

#[test]
fn apply_span_absolute_outside_refuses() {
    // Absolute paths outside the tree refuse the same way.
    let tree = fixture_tree(
        "apply-absoutside",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
        ],
    );
    let outside_root = fixture_tree("apply-absoutside-out", &[("outside.rs", "x.ta + y\n")]);
    let before_outside = std::fs::read_to_string(outside_root.join("outside.rs")).expect("read");
    let file = outside_root.join("outside.rs").display().to_string();
    let call1 = format!(
        "{}\n",
        compiler_message(
            Some("E0609"),
            "error",
            "no field `ta` on type `&Engine`",
            vec![primary_span(&file, 2, 4, 1, 3)],
        )
    );
    let cargo = fake_cargo("apply-absoutside", &[call1]);
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "foreign_span"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert_eq!(
        std::fs::read_to_string(outside_root.join("outside.rs")).expect("read"),
        before_outside,
        "outside.rs untouched"
    );
}

#[test]
#[cfg(unix)]
fn apply_span_absolute_aliased_outside_refuses() {
    // An absolute path spelled outside the tree refuses even when a
    // symlink aliases it back inside: reported spellings outside the
    // tree are never trusted, whatever they resolve to.
    let tree = fixture_tree(
        "apply-aliasoutside",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
        ],
    );
    let outside_root = fixture_tree("apply-aliasoutside-out", &[("placeholder.txt", "x\n")]);
    std::os::unix::fs::symlink(&tree, outside_root.join("linkback")).expect("symlink");
    let before = tree_bytes(&tree);
    let file = outside_root
        .join("linkback")
        .join("src/user.rs")
        .display()
        .to_string();
    let (start, end, line, col) = locate(USER_BASE, "ta", 0);
    let call1 = format!(
        "{}\n",
        compiler_message(
            Some("E0609"),
            "error",
            "no field `ta` on type `&Engine`",
            vec![primary_span(&file, start, end, line, col)],
        )
    );
    let cargo = fake_cargo("apply-aliasoutside", &[call1]);
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "foreign_span"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    for (rel, content) in &before {
        assert_eq!(
            &std::fs::read_to_string(tree.join(rel)).expect("read"),
            content,
            "{rel} restored"
        );
    }
}

#[test]
fn apply_span_absolute_inside_rewrites() {
    // Absolute in-tree spans (what rustc usually emits) keep
    // working: the site rewrites, nothing refuses.
    let tree = fixture_tree(
        "apply-absinside",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
        ],
    );
    let file = tree.join("src/user.rs").display().to_string();
    let (start, end, line, col) = locate(USER_BASE, "ta", 0);
    let call1 = format!(
        "{}\n",
        compiler_message(
            Some("E0609"),
            "error",
            "no field `ta` on type `&Engine`",
            vec![primary_span(&file, start, end, line, col)],
        )
    );
    let cargo = fake_cargo("apply-absinside", &[call1, String::new()]);
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(
        report.ok,
        "want ok: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    let user = std::fs::read_to_string(tree.join("src/user.rs")).expect("read");
    assert!(user.contains("engine.trace.ta"), "{user}");
}

#[test]
fn apply_span_empty_path_refuses() {
    // An empty span file refuses instead of addressing the tree.
    let tree = fixture_tree(
        "apply-emptyspan",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
        ],
    );
    let call1 = format!(
        "{}\n",
        compiler_message(
            Some("E0609"),
            "error",
            "no field `ta` on type `&Engine`",
            vec![primary_span("", 2, 4, 1, 3)],
        )
    );
    let cargo = fake_cargo("apply-emptyspan", &[call1]);
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "foreign_span"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}

#[test]
#[cfg(unix)]
fn apply_span_symlink_dir_refuses() {
    // A span through a symlinked directory that leads outside the
    // tree refuses: canonical containment proves the escape.
    let tree = fixture_tree(
        "apply-symlinkdir",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
        ],
    );
    let outside_root = fixture_tree("apply-symlinkdir-out", &[("x.rs", "x.ta + y\n")]);
    std::os::unix::fs::symlink(&outside_root, tree.join("linkdir")).expect("symlink");
    let before_outside = std::fs::read_to_string(outside_root.join("x.rs")).expect("read");
    let call1 = format!(
        "{}\n",
        compiler_message(
            Some("E0609"),
            "error",
            "no field `ta` on type `&Engine`",
            vec![primary_span("linkdir/x.rs", 2, 4, 1, 3)],
        )
    );
    let cargo = fake_cargo("apply-symlinkdir", &[call1]);
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "foreign_span"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert_eq!(
        std::fs::read_to_string(outside_root.join("x.rs")).expect("read"),
        before_outside,
        "outside x.rs untouched"
    );
}

#[test]
fn second_engine_definition_refuses() {
    // A second `Engine` anywhere in the tree fails the uniqueness
    // proof before any edit: nothing is written at all.
    let other = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine;\n";
    let tree = fixture_tree(
        "apply-two-engines",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
            ("src/other.rs", other),
        ],
    );
    let before: Vec<(String, String)> = [
        "src/engine.rs",
        "src/engine/trace.rs",
        "src/user.rs",
        "src/other.rs",
    ]
    .iter()
    .map(|rel| {
        (
            rel.to_string(),
            std::fs::read_to_string(tree.join(rel)).expect("read"),
        )
    })
    .collect();
    let cargo = fake_cargo("apply-two-engines", &[String::new()]);
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(!report.ok, "want refusal");
    let detail = report
        .records
        .iter()
        .find(|record| record.kind == "engine_identity")
        .unwrap_or_else(|| {
            panic!(
                "want engine_identity: {}",
                serde_json::to_string_pretty(&report.records).expect("json")
            )
        })
        .detail
        .clone();
    assert!(
        detail.contains("src/other.rs") && detail.contains("2 types"),
        "detail lists both sites: {detail}"
    );
    for (rel, content) in &before {
        assert_eq!(
            &std::fs::read_to_string(tree.join(rel)).expect("read"),
            content,
            "{rel}"
        );
    }
}
