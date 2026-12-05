// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Move-verifier tests (M0.3 step 1).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use p11scope_archcheck::{ArchError, moves};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn stage_fixture(name: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir =
        std::env::temp_dir().join(format!("archcheck-{}-{}-{}", name, std::process::id(), id));
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    copy_dir(&src, &dir);
    dir
}

fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    let mut entries: Vec<_> = std::fs::read_dir(src)
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let target = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

fn files(names: &[&str]) -> Vec<PathBuf> {
    names.iter().map(PathBuf::from).collect()
}

#[test]
fn moves_accepts_impl_split_across_child_modules() {
    let root = stage_fixture("moves_impl_split");
    let report = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["parent.rs", "child.rs"]),
    )
    .unwrap();
    assert!(report.is_move_only(), "expected move-only, got {report:?}");
    assert_eq!(report.items_base, 6, "{report:?}");
    assert_eq!(report.items_head, 6, "{report:?}");
    assert_eq!(report.moved, 2, "{report:?}");
    assert_eq!(report.visibility_widened, 0, "{report:?}");
    assert_eq!(report.reexports_added, 0, "{report:?}");
    assert_eq!(report.mods_created, 1, "{report:?}");
}

#[test]
fn moves_accepts_visibility_widened_to_split_root() {
    let root = stage_fixture("moves_vis_widen");
    let report = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["parent.rs", "child.rs"]),
    )
    .unwrap();
    assert!(report.is_move_only(), "expected move-only, got {report:?}");
    assert_eq!(report.items_base, 3, "{report:?}");
    assert_eq!(report.items_head, 3, "{report:?}");
    assert_eq!(report.moved, 1, "{report:?}");
    assert_eq!(report.visibility_widened, 1, "{report:?}");
    assert_eq!(report.reexports_added, 1, "{report:?}");
    assert_eq!(report.mods_created, 1, "{report:?}");
}

#[test]
fn moves_rejects_changed_body() {
    let root = stage_fixture("moves_changed");
    let report = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["parent.rs"]),
    )
    .unwrap();
    assert!(!report.is_move_only(), "expected a diff, got {report:?}");
    assert_eq!(report.changed.len(), 1, "{report:?}");
    assert!(report.changed[0].contains("compute"), "{report:?}");
    assert!(report.missing.is_empty(), "{report:?}");
    assert!(report.extra.is_empty(), "{report:?}");
}

#[test]
fn moves_rejects_dropped_item() {
    let root = stage_fixture("moves_dropped");
    let report = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["parent.rs"]),
    )
    .unwrap();
    assert!(!report.is_move_only(), "expected a diff, got {report:?}");
    assert_eq!(report.missing.len(), 1, "{report:?}");
    assert!(report.missing[0].contains("dropped"), "{report:?}");
    assert!(report.changed.is_empty(), "{report:?}");
    assert!(report.extra.is_empty(), "{report:?}");
}

#[test]
fn moves_rejects_duplicated_item() {
    let root = stage_fixture("moves_duplicated");
    let report = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["parent.rs"]),
    )
    .unwrap();
    assert!(!report.is_move_only(), "expected a diff, got {report:?}");
    assert_eq!(report.extra.len(), 1, "{report:?}");
    assert!(report.extra[0].contains("once"), "{report:?}");
    assert!(report.changed.is_empty(), "{report:?}");
    assert!(report.missing.is_empty(), "{report:?}");
}

#[test]
fn moves_keeps_cfg_test_items_and_attribute_stacks() {
    let root = stage_fixture("moves_cfg_test");
    let report = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["parent.rs", "tests.rs"]),
    )
    .unwrap();
    assert!(report.is_move_only(), "expected move-only, got {report:?}");
    assert_eq!(report.moved, 2, "{report:?}");
    // The extracted declaration matches the inline envelope; it is proven,
    // not allowlisted.
    assert_eq!(report.mods_created, 0, "{report:?}");

    // Failure twin: dropping one attribute line is a changed body.
    let tests_rs = root.join("head/tests.rs");
    let text = std::fs::read_to_string(&tests_rs).unwrap();
    let stripped = text.replace("#[ignore = \"needs hardware\"]\n", "");
    assert_ne!(text, stripped, "twin edit did not apply");
    std::fs::write(&tests_rs, stripped).unwrap();
    let report = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["parent.rs", "tests.rs"]),
    )
    .unwrap();
    assert!(!report.is_move_only(), "expected a diff, got {report:?}");
    assert_eq!(report.changed.len(), 1, "{report:?}");
    assert!(report.changed[0].contains("slow_path"), "{report:?}");
}

#[test]
fn moves_handles_generic_impl_headers() {
    let root = stage_fixture("moves_generic_impl");
    let report = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["parent.rs", "child.rs"]),
    )
    .unwrap();
    assert!(report.is_move_only(), "expected move-only, got {report:?}");
    assert_eq!(report.moved, 1, "{report:?}");
    assert_eq!(report.mods_created, 1, "{report:?}");

    // Failure twin: loosening the impl header is a changed method.
    let child_rs = root.join("head/child.rs");
    let text = std::fs::read_to_string(&child_rs).unwrap();
    let loosened = text.replace(
        "impl<Source: ProcessSource> InventoryCoordinator<Source>",
        "impl<Source> InventoryCoordinator<Source>",
    );
    assert_ne!(text, loosened, "twin edit did not apply");
    std::fs::write(&child_rs, loosened).unwrap();
    let report = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["parent.rs", "child.rs"]),
    )
    .unwrap();
    assert!(!report.is_move_only(), "expected a diff, got {report:?}");
    assert_eq!(report.changed.len(), 1, "{report:?}");
    assert!(report.changed[0].contains("second"), "{report:?}");
}

#[test]
fn moves_rejects_visibility_widened_to_pub() {
    // The plan allows widening "to at most pub(in <the split root>)": a
    // widening all the way to `pub` must fail.
    let root = stage_fixture("moves_vis_widen");
    let child_rs = root.join("head/child.rs");
    let text = std::fs::read_to_string(&child_rs).unwrap();
    let widened = text.replace("pub(super) fn secret", "pub fn secret");
    assert_ne!(text, widened, "twin edit did not apply");
    std::fs::write(&child_rs, widened).unwrap();
    let report = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["parent.rs", "child.rs"]),
    )
    .unwrap();
    assert!(!report.is_move_only(), "expected a diff, got {report:?}");
    assert_eq!(report.visibility_widened, 0, "{report:?}");
    assert_eq!(report.changed.len(), 1, "{report:?}");
    assert!(report.changed[0].contains("secret"), "{report:?}");
}

#[test]
fn moves_empty_file_list_is_a_usage_error() {
    let root = stage_fixture("moves_changed");
    let error = moves::verify(&root.join("base"), &root.join("head"), &[]).unwrap_err();
    match &error {
        ArchError::Usage(message) => assert_eq!(
            message, "moves: no files listed",
            "unexpected usage error: {error:?}"
        ),
        other => panic!("expected Usage, got {other:?}"),
    }
}

#[test]
fn moves_missing_file_on_both_sides_is_a_usage_error() {
    let root = stage_fixture("moves_changed");
    let error = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["parent.rs", "no-such-file.rs"]),
    )
    .unwrap_err();
    match &error {
        ArchError::Usage(message) => assert_eq!(
            message,
            &format!(
                "moves: no-such-file.rs exists on neither side (base {}, head {})",
                root.join("base").display(),
                root.join("head").display()
            ),
            "unexpected usage error: {error:?}"
        ),
        other => panic!("expected Usage, got {other:?}"),
    }
}

#[test]
fn moves_collects_multi_homed_files_under_every_home() {
    // `c.rs` is declared by both `a.rs` and `b.rs`, so its items
    // compare under both module paths (with the file entry per home).
    let root = stage_fixture("moves_multihome");
    let report = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["a.rs", "b.rs", "c.rs"]),
    )
    .unwrap();
    assert!(report.is_move_only(), "expected move-only, got {report:?}");
    // Each declarer contributes its file entry, its function and the
    // `mod c` envelope (3 each); the shared child contributes its
    // file entry and function under both homes (4).
    assert_eq!(report.items_base, 10, "{report:?}");
    assert_eq!(report.items_head, 10, "{report:?}");
    assert_eq!(report.moved, 0, "{report:?}");
}

#[test]
fn moves_skips_files_unreachable_after_cfg() {
    // `frag.rs` is included only under `cfg(windows)`: on Linux the
    // gated `include!` itself is never compiled and contributes
    // nothing, like the fragment's `f` (fix round 2, Devin #1).
    let root = stage_fixture("moves_unreachable");
    let report = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["p.rs", "frag.rs"]),
    )
    .unwrap();
    assert!(report.is_move_only(), "expected move-only, got {report:?}");
    // The file entry and `g` (2); the gated `include!` and the
    // fragment's `f` are absent on both sides.
    assert_eq!(report.items_base, 2, "{report:?}");
    assert_eq!(report.items_head, 2, "{report:?}");
}

#[test]
fn moves_links_cfg_attr_payload_gated_child() {
    // The declaration's gate comes from a `cfg_attr` payload; the
    // payload feature joins the union, the child homes, and its
    // items compare (without the payload the file would vanish
    // from both sides).
    let root = stage_fixture("moves_cfg_attr_payload");
    let report = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["parent.rs", "child.rs"]),
    )
    .unwrap();
    assert!(report.is_move_only(), "expected move-only, got {report:?}");
    // The file entry plus the attributed declaration on the parent
    // side (2), the file entry plus `f` on the child side (2).
    assert_eq!(report.items_base, 4, "{report:?}");
    assert_eq!(report.items_head, 4, "{report:?}");
}

#[test]
fn moves_accepts_spellings_with_missing_intermediate_dirs() {
    // Cleaning happens before existence probes: `sub/../x.rs` works
    // even though `sub/` does not exist on either side.
    let root = stage_fixture("moves_mixed_spellings");
    let report = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["parent.rs", "sub/../x.rs"]),
    )
    .unwrap();
    assert!(report.is_move_only(), "expected move-only, got {report:?}");
    assert_eq!(report.items_base, 4, "{report:?}");
    assert_eq!(report.items_head, 4, "{report:?}");
}

#[test]
fn moves_accepts_unclean_file_spellings() {
    // `--files` entries with `.`/`..` segments clean to the same
    // listed files the edges link: spelling never changes the tree.
    let root = stage_fixture("moves_unclean");
    std::fs::create_dir_all(root.join("base/sub")).unwrap();
    std::fs::create_dir_all(root.join("head/sub")).unwrap();
    let report = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["sub/../top.rs", "sub/../x.rs"]),
    )
    .unwrap();
    assert!(report.is_move_only(), "expected move-only, got {report:?}");
    assert_eq!(report.items_base, 5, "{report:?}");
    assert_eq!(report.items_head, 5, "{report:?}");
}

#[test]
fn moves_accepts_absolute_file_entries() {
    // Absolute `--files` entries are used as is on both sides: the
    // file compares against itself with a full item count, never a
    // vacuous empty pass (anchors drop out of the staged keys).
    let root = stage_fixture("moves_changed");
    let entry = root.join("base/parent.rs");
    let report = moves::verify(&root.join("base"), &root.join("head"), &[entry]).unwrap();
    assert!(report.is_move_only(), "expected move-only, got {report:?}");
    assert_eq!(report.items_base, 2, "{report:?}");
    assert_eq!(report.items_head, 2, "{report:?}");
}

#[test]
fn moves_compares_existing_module_declarations() {
    // Bare declarations of long-existing files compare as
    // envelopes on both sides: nothing is created, nothing moves.
    let root = stage_fixture("moves_existing_decl");
    let report = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["parent.rs", "m.rs"]),
    )
    .unwrap();
    assert!(report.is_move_only(), "expected move-only, got {report:?}");
    assert_eq!(report.items_base, 4, "{report:?}");
    assert_eq!(report.items_head, 4, "{report:?}");
    assert_eq!(report.mods_created, 0, "{report:?}");
}

#[test]
fn moves_malformed_file_is_a_parse_error() {
    // An unparseable compared file is a typed parse error naming
    // the file, never error-tolerant guesswork.
    let root = stage_fixture("moves_changed");
    std::fs::write(root.join("base/bad.rs"), "pub fn broken( {}\n").unwrap();
    let error = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["parent.rs", "bad.rs"]),
    )
    .unwrap_err();
    match &error {
        ArchError::Parse {
            file,
            line,
            message,
        } => {
            assert_eq!(
                file,
                &root.join("base/bad.rs").display().to_string(),
                "{error:?}"
            );
            assert_eq!(*line, 1, "{error:?}");
            assert!(!message.is_empty(), "empty message: {error:?}");
        }
        other => panic!("expected Parse, got {other:?}"),
    }
}

#[test]
fn moves_cfg_dead_items_do_not_count() {
    // cfg-inactive items are never compiled: a base-only `#[cfg(any())]`
    // function, method and foreign item are not missing (fix round 2,
    // Devin #1).
    let root = stage_fixture("moves_cfg_dead");
    let report = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["parent.rs"]),
    )
    .unwrap();
    assert!(report.is_move_only(), "expected move-only, got {report:?}");
    assert_eq!(report.items_base, 5, "{report:?}");
    assert_eq!(report.items_head, 5, "{report:?}");
    assert_eq!(report.moved, 0, "{report:?}");
}

#[test]
fn moves_cfg_malformed_item_refuses() {
    // A malformed cfg predicate refuses comparison with a typed
    // refusal (the predicate line), never a silent drop or guess.
    let root = stage_fixture("moves_cfg_malformed");
    let error = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["parent.rs"]),
    )
    .unwrap_err();
    match &error {
        ArchError::Unsupported { file, line, kind } => {
            assert!(
                matches!(kind, p11scope_archcheck::RefusalKind::InvalidCfg),
                "{error:?}"
            );
            assert_eq!(
                file,
                &root.join("base/parent.rs").display().to_string(),
                "{error:?}"
            );
            assert_eq!(*line, 9, "{error:?}");
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }
}
