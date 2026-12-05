//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Round trip on a fixture: `apply` with a fake `cargo check`, then
//! `apply --inverse` against a reference copy, gives back the base
//! tree byte for byte (including a `pub(crate)` visibility that only
//! the reference restores).

#[path = "common/mod.rs"]
mod common;

use common::{
    compiler_message, copy_tree, fake_cargo, fixture_tree, locate, one_config, primary_span,
    spec_text, test_root,
};

const ENGINE: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine {\n    keep: u32,\n    pub(crate) ta: u32,\n    tb: u32,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            ta: 1,\n            tb: 2,\n        }\n    }\n}\n";
const USER: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nuse crate::engine::Engine;\npub fn run(engine: &Engine) -> u32 {\n    engine.ta + engine.tb\n}\n";

fn trees_equal(a: &std::path::Path, b: &std::path::Path) {
    let mut stack = vec![a.to_path_buf()];
    let mut count = 0;
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("readdir") {
            let entry = entry.expect("entry");
            let path = entry.path();
            let rel = path.strip_prefix(a).expect("prefix");
            if entry.file_type().expect("ft").is_dir() {
                stack.push(path);
            } else {
                count += 1;
                let left = std::fs::read(&path).expect("read");
                let right = std::fs::read(b.join(rel)).expect("read other");
                assert_eq!(left, right, "{}", rel.display());
            }
        }
    }
    assert!(count > 0, "empty tree");
}

#[test]
fn round_trip() {
    let base = fixture_tree(
        "roundtrip-base",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", ENGINE),
            ("src/user.rs", USER),
        ],
    );
    let reference = test_root().join("roundtrip-ref");
    copy_tree(&base, &reference);
    let (start, end, line, col) = locate(USER, "ta", 0);
    let (start2, end2, line2, col2) = locate(USER, "tb", 0);
    let call1 = format!(
        "{}\n{}\n",
        compiler_message(
            Some("E0609"),
            "error",
            "no field `ta` on type `&Engine`",
            vec![primary_span("src/user.rs", start, end, line, col)],
        ),
        compiler_message(
            Some("E0609"),
            "error",
            "no field `tb` on type `&Engine`",
            vec![primary_span("src/user.rs", start2, end2, line2, col2)],
        ),
    );
    let cargo = fake_cargo("roundtrip-base", &[call1, String::new()]);
    let forward = p11scope_regroup::apply::apply(
        &base.join("spec.toml"),
        &base,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(
        forward.ok,
        "forward: {}",
        serde_json::to_string_pretty(&forward.records).expect("json")
    );
    // Forward proves regroup-only against the reference copy.
    let proof = p11scope_regroup::verify::verify(&base.join("spec.toml"), &reference, &base, &[])
        .expect("verify runs");
    assert!(
        proof.ok,
        "forward proof: {}",
        serde_json::to_string_pretty(&proof.records).expect("json")
    );
    // Inverse gives back the base tree byte for byte.
    let backward = p11scope_regroup::apply::apply(
        &base.join("spec.toml"),
        &base,
        &[],
        &one_config(),
        &[],
        true,
        Some(reference.as_path()),
    )
    .expect("inverse runs");
    assert!(
        backward.ok,
        "inverse: {}",
        serde_json::to_string_pretty(&backward.records).expect("json")
    );
    trees_equal(&base, &reference);
}

#[test]
fn inverse_broken_reference_rolls_back() {
    // A reference whose struct shape breaks after the forward run:
    // inverse errors past staged import writes, and the drop rolls
    // the tree back byte for byte (child owner, so imports stage).
    let engine = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nmod trace;\npub struct Engine {\n    keep: u32,\n    ta: u32,\n    tb: u32,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            ta: 1,\n            tb: 2,\n        }\n    }\n}\n";
    let trace = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub fn helper() -> u32 {\n    7\n}\n";
    let base = fixture_tree(
        "roundtrip-brokenref-base",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", engine),
            ("src/engine/trace.rs", trace),
            ("src/user.rs", USER),
        ],
    );
    let reference = test_root().join("roundtrip-brokenref-ref");
    copy_tree(&base, &reference);
    let (start, end, line, col) = locate(USER, "ta", 0);
    let (start2, end2, line2, col2) = locate(USER, "tb", 0);
    let call1 = format!(
        "{}\n{}\n",
        compiler_message(
            Some("E0609"),
            "error",
            "no field `ta` on type `&Engine`",
            vec![primary_span("src/user.rs", start, end, line, col)],
        ),
        compiler_message(
            Some("E0609"),
            "error",
            "no field `tb` on type `&Engine`",
            vec![primary_span("src/user.rs", start2, end2, line2, col2)],
        ),
    );
    let cargo = fake_cargo("roundtrip-brokenref-base", &[call1, String::new()]);
    let forward = p11scope_regroup::apply::apply(
        &base.join("spec.toml"),
        &base,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(
        forward.ok,
        "forward: {}",
        serde_json::to_string_pretty(&forward.records).expect("json")
    );
    // Snapshot the applied tree, then break the reference shape
    // (the struct file exists but holds no struct: the import writes
    // stage before the reference shape load fails).
    let snapshot = test_root().join("roundtrip-brokenref-snap");
    copy_tree(&base, &snapshot);
    std::fs::write(reference.join("src/engine.rs"), "").expect("break reference");
    let backward = p11scope_regroup::apply::apply(
        &base.join("spec.toml"),
        &base,
        &[],
        &one_config(),
        &[],
        true,
        Some(reference.as_path()),
    );
    assert!(backward.is_err(), "want a hard error, got ok");
    trees_equal(&base, &snapshot);
}

const SCAT_ENGINE: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine {\n    keep: u32,\n    ta: u32,\n    keep2: u32,\n    // Detached note about tb.\n    tb: Vec<u32>,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            ta: 1,\n            // Detached ctor note.\n            keep2: 2,\n            tb: vec![\n                3,\n            ],\n        }\n    }\n}\n";
const SCAT_USER: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nuse crate::engine::Engine;\npub fn run(engine: &Engine) -> u32 {\n    engine\n        .ta + engine.tb.len() as u32\n}\n";

#[test]
fn round_trip_scattered() {
    // Scattered fields come back to reference positions (not one
    // clump): interleaved keeps, detached comments in struct and
    // ctor, a multi-line entry, and a split-chain call site whose
    // EOL segment the inverse strips.
    let base = fixture_tree(
        "roundtrip-scat-base",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", SCAT_ENGINE),
            ("src/user.rs", SCAT_USER),
        ],
    );
    let reference = test_root().join("roundtrip-scat-ref");
    copy_tree(&base, &reference);
    let (start, end, line, col) = locate(SCAT_USER, "ta", 0);
    let (start2, end2, line2, col2) = locate(SCAT_USER, "tb", 0);
    let call1 = format!(
        "{}\n{}\n",
        compiler_message(
            Some("E0609"),
            "error",
            "no field `ta` on type `&Engine`",
            vec![primary_span("src/user.rs", start, end, line, col)],
        ),
        compiler_message(
            Some("E0609"),
            "error",
            "no field `tb` on type `&Engine`",
            vec![primary_span("src/user.rs", start2, end2, line2, col2)],
        ),
    );
    let cargo = fake_cargo("roundtrip-scat", &[call1, String::new()]);
    let forward = p11scope_regroup::apply::apply(
        &base.join("spec.toml"),
        &base,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(
        forward.ok,
        "forward: {}",
        serde_json::to_string_pretty(&forward.records).expect("json")
    );
    let proof = p11scope_regroup::verify::verify(&base.join("spec.toml"), &reference, &base, &[])
        .expect("verify runs");
    assert!(
        proof.ok,
        "forward proof: {}",
        serde_json::to_string_pretty(&proof.records).expect("json")
    );
    let backward = p11scope_regroup::apply::apply(
        &base.join("spec.toml"),
        &base,
        &[],
        &one_config(),
        &[],
        true,
        Some(reference.as_path()),
    )
    .expect("inverse runs");
    assert!(
        backward.ok,
        "inverse: {}",
        serde_json::to_string_pretty(&backward.records).expect("json")
    );
    trees_equal(&base, &reference);
}

const GAP_ENGINE: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine {\n    keep: u32,\n    trace: TraceState,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            trace: TraceState {\n                ta: 1,\n            },\n        }\n    }\n\n    fn bump(&mut self) -> u32 {\n        self.trace.ta + 1\n    }\n\n    fn fetch(&self) -> u32 {\n        self.trace.ta + 2\n    }\n}\n\npub(super) struct TraceState {\n    pub(super) ta: u32,\n}\n";
const GAP_USER: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nuse crate::engine::Engine;\npub fn run(engine: &mut Engine) -> u32 {\n    engine.bump() + engine.fetch()\n}\n";

#[test]
fn round_trip_lift_gaps() {
    // Blank-separated methods: stacked reinserts must not starve
    // each other's above-blanks. Same flow as round_trip_lift.
    let base = fixture_tree(
        "roundtrip-gap-base",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine.rs", &["ta"]),
            ),
            ("src/engine.rs", GAP_ENGINE),
            ("src/user.rs", GAP_USER),
        ],
    );
    let reference = test_root().join("roundtrip-gap-ref");
    copy_tree(&base, &reference);
    let (start, end, line, col) = locate(GAP_USER, "bump", 0);
    let (start2, end2, line2, col2) = locate(GAP_USER, "fetch", 0);
    let call1 = format!(
        "{}\n{}\n",
        compiler_message(
            Some("E0599"),
            "error",
            "no method named `bump` found for struct `Engine` in the current scope",
            vec![primary_span("src/user.rs", start, end, line, col)],
        ),
        compiler_message(
            Some("E0599"),
            "error",
            "no method named `fetch` found for struct `Engine` in the current scope",
            vec![primary_span("src/user.rs", start2, end2, line2, col2)],
        ),
    );
    let cargo = fake_cargo("roundtrip-gap", &[call1, String::new()]);
    let forward = p11scope_regroup::lift::lift(
        &base.join("spec.toml"),
        &base,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("lift runs");
    assert!(
        forward.ok,
        "forward: {}",
        serde_json::to_string_pretty(&forward.records).expect("json")
    );
    let proof = p11scope_regroup::verify::verify(&base.join("spec.toml"), &reference, &base, &[])
        .expect("verify runs");
    assert!(
        proof.ok,
        "forward proof: {}",
        serde_json::to_string_pretty(&proof.records).expect("json")
    );
    let backward = p11scope_regroup::lift::lift(
        &base.join("spec.toml"),
        &base,
        &[],
        &one_config(),
        &[],
        true,
        Some(reference.as_path()),
    )
    .expect("inverse runs");
    assert!(
        backward.ok,
        "inverse: {}",
        serde_json::to_string_pretty(&backward.records).expect("json")
    );
    trees_equal(&base, &reference);
}

const DUO_SPEC: &str = "schema_version = 1\n\n[struct]\nname = \"Engine\"\nfile = \"src/engine.rs\"\nconstructor = \"empty\"\n\n[[component]]\nfield = \"trace\"\nstruct_name = \"TraceState\"\nowner_file = \"src/engine.rs\"\nfields = [\"ta\"]\n\n[[component]]\nfield = \"loader\"\nstruct_name = \"LoaderState\"\nowner_file = \"src/engine.rs\"\nfields = [\"la\", \"lb\"]\n";
const DUO_ENGINE: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine {\n    keep: u32,\n    ta: u32,\n    keep2: u32,\n    la: u32,\n    lb: u32,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            ta: 1,\n            keep2: 2,\n            la: 3,\n            lb: 4,\n        }\n    }\n}\n";
const DUO_USER: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nuse crate::engine::Engine;\npub fn run(engine: &Engine) -> u32 {\n    engine.ta + engine.la + engine.lb\n}\n";

#[test]
fn round_trip_two_comp() {
    // Two components: while trace inverts, the loader slot is
    // carried and its sibling field skipped (not mistaken for a
    // keep). Byte-exact both ways.
    let base = fixture_tree(
        "roundtrip-duo-base",
        &[
            ("spec.toml", DUO_SPEC),
            ("src/engine.rs", DUO_ENGINE),
            ("src/user.rs", DUO_USER),
        ],
    );
    let reference = test_root().join("roundtrip-duo-ref");
    copy_tree(&base, &reference);
    let (start, end, line, col) = locate(DUO_USER, "ta", 0);
    // `.la`/`.lb` anchor past the SPDX header ("later"); the span is
    // the ident alone.
    let (start2, end2, line2, col2) = locate(DUO_USER, ".la", 0);
    let (start2, col2) = (start2 + 1, col2 + 1);
    let (start3, end3, line3, col3) = locate(DUO_USER, ".lb", 0);
    let (start3, col3) = (start3 + 1, col3 + 1);
    let call1 = format!(
        "{}\n{}\n{}\n",
        compiler_message(
            Some("E0609"),
            "error",
            "no field `ta` on type `&Engine`",
            vec![primary_span("src/user.rs", start, end, line, col)],
        ),
        compiler_message(
            Some("E0609"),
            "error",
            "no field `la` on type `&Engine`",
            vec![primary_span("src/user.rs", start2, end2, line2, col2)],
        ),
        compiler_message(
            Some("E0609"),
            "error",
            "no field `lb` on type `&Engine`",
            vec![primary_span("src/user.rs", start3, end3, line3, col3)],
        ),
    );
    let cargo = fake_cargo("roundtrip-duo", &[call1, String::new()]);
    let forward = p11scope_regroup::apply::apply(
        &base.join("spec.toml"),
        &base,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(
        forward.ok,
        "forward: {}",
        serde_json::to_string_pretty(&forward.records).expect("json")
    );
    let proof = p11scope_regroup::verify::verify(&base.join("spec.toml"), &reference, &base, &[])
        .expect("verify runs");
    assert!(
        proof.ok,
        "forward proof: {}",
        serde_json::to_string_pretty(&proof.records).expect("json")
    );
    let backward = p11scope_regroup::apply::apply(
        &base.join("spec.toml"),
        &base,
        &[],
        &one_config(),
        &[],
        true,
        Some(reference.as_path()),
    )
    .expect("inverse runs");
    assert!(
        backward.ok,
        "inverse: {}",
        serde_json::to_string_pretty(&backward.records).expect("json")
    );
    trees_equal(&base, &reference);
}

const LIFT_ENGINE: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine {\n    keep: u32,\n    trace: TraceState,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            trace: TraceState {\n                ta: 1,\n            },\n        }\n    }\n    fn bump(&mut self) -> u32 {\n        self.trace.ta + 1\n    }\n    fn fetch(\n        &self,\n        deep: bool,\n    ) -> u32 {\n        self.trace.ta + deep as u32\n    }\n}\n\npub(super) struct TraceState {\n    pub(super) ta: u32,\n}\n";
const LIFT_USER: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nuse crate::engine::Engine;\npub fn run(engine: &mut Engine) -> u32 {\n    engine.bump() + engine.fetch(true)\n}\n";

#[test]
fn round_trip_lift() {
    // Post-apply base: two methods (single-line and multi-line
    // receivers) lift forward, then the inverse restores the tree
    // byte for byte. The receivers must survive untouched: the
    // inverse freezes signatures and only un-shortens bodies.
    let base = fixture_tree(
        "roundtrip-lift-base",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine.rs", &["ta"]),
            ),
            ("src/engine.rs", LIFT_ENGINE),
            ("src/user.rs", LIFT_USER),
        ],
    );
    let reference = test_root().join("roundtrip-lift-ref");
    copy_tree(&base, &reference);
    let (start, end, line, col) = locate(LIFT_USER, "bump", 0);
    let (start2, end2, line2, col2) = locate(LIFT_USER, "fetch", 0);
    let call1 = format!(
        "{}\n{}\n",
        compiler_message(
            Some("E0599"),
            "error",
            "no method named `bump` found for struct `Engine` in the current scope",
            vec![primary_span("src/user.rs", start, end, line, col)],
        ),
        compiler_message(
            Some("E0599"),
            "error",
            "no method named `fetch` found for struct `Engine` in the current scope",
            vec![primary_span("src/user.rs", start2, end2, line2, col2)],
        ),
    );
    let cargo = fake_cargo("roundtrip-lift", &[call1, String::new()]);
    let forward = p11scope_regroup::lift::lift(
        &base.join("spec.toml"),
        &base,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("lift runs");
    assert!(
        forward.ok,
        "forward: {}",
        serde_json::to_string_pretty(&forward.records).expect("json")
    );
    let proof = p11scope_regroup::verify::verify(&base.join("spec.toml"), &reference, &base, &[])
        .expect("verify runs");
    assert!(
        proof.ok,
        "forward proof: {}",
        serde_json::to_string_pretty(&proof.records).expect("json")
    );
    let backward = p11scope_regroup::lift::lift(
        &base.join("spec.toml"),
        &base,
        &[],
        &one_config(),
        &[],
        true,
        Some(reference.as_path()),
    )
    .expect("inverse runs");
    assert!(
        backward.ok,
        "inverse: {}",
        serde_json::to_string_pretty(&backward.records).expect("json")
    );
    trees_equal(&base, &reference);
}
