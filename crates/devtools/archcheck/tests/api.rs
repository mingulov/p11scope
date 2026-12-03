// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Public-API tests (M0.3 step 1).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use p11scope_archcheck::api;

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

#[test]
fn api_lists_public_items_with_signatures() {
    let root = stage_fixture("api");
    let items = api::public_items(&root).unwrap();
    let paths: Vec<&str> = items.iter().map(|item| item.path.as_str()).collect();
    for expected in [
        "top",
        "Pub",
        "LIMIT",
        "Pub::method",
        "Worker",
        "Worker::work",
        "inner",
        "inner::Helper",
        "inner::Helper::help",
        "Helper",
        "HashMap",
        "HashSet",
    ] {
        assert!(
            paths.contains(&expected),
            "missing {expected}; got {paths:?}"
        );
    }
    for absent in ["Priv", "Pub::hidden", "crate_only"] {
        assert!(
            !paths.iter().any(|path| path.contains(absent)),
            "private item {absent} leaked; got {paths:?}"
        );
    }
    let top = items.iter().find(|item| item.path == "top").unwrap();
    assert_eq!(top.kind, "fn", "{top:?}");
    assert!(
        top.signature.contains("level") && top.signature.contains("u32"),
        "unexpected signature: {}",
        top.signature
    );
    let method = items
        .iter()
        .find(|item| item.path == "Pub::method")
        .unwrap();
    assert_eq!(method.kind, "method", "{method:?}");
    assert!(
        method.signature.contains("method"),
        "unexpected signature: {}",
        method.signature
    );
    let helper = items
        .iter()
        .find(|item| item.path == "inner::Helper")
        .unwrap();
    assert_eq!(helper.kind, "struct", "{helper:?}");
    assert!(helper.file.ends_with("inner.rs"), "{helper:?}");
    for item in &items {
        assert!(item.line > 0, "{item:?}");
        assert!(!item.signature.is_empty(), "{item:?}");
    }
}

#[test]
fn api_respects_privacy_and_path_attr() {
    // A `pub` item in a file loaded by a private `mod` is not API; items
    // in a `#[path]`-mapped file are reported under the declared module
    // name, not the file layout; a `#[macro_export]` macro escapes its
    // private module to the crate root.
    let root = stage_fixture("api_privacy");
    let items = api::public_items(&root).unwrap();
    let paths: Vec<&str> = items.iter().map(|item| item.path.as_str()).collect();
    assert_eq!(
        paths,
        vec!["exposed", "exposed::shown", "leaked"],
        "unexpected API inventory: {items:?}"
    );
    let shown = items
        .iter()
        .find(|item| item.path == "exposed::shown")
        .unwrap();
    assert_eq!(shown.kind, "fn", "{shown:?}");
    assert!(shown.file.ends_with("file.rs"), "{shown:?}");
}

#[test]
fn api_resolves_nested_path_modules() {
    // `#[path = "inventory.rs"]` inside `discovery::engine` is relative to
    // the containing file's directory: items land under
    // `discovery::engine::inventory`, not `discovery::inventory`.
    let root = stage_fixture("api_nested");
    let items = api::public_items(&root).unwrap();
    let paths: Vec<&str> = items.iter().map(|item| item.path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "discovery",
            "discovery::engine",
            "discovery::engine::inventory",
            "discovery::engine::inventory::edge",
            "discovery::engine::inventory::secret",
            "inspect_system",
            "inspect_system::count",
        ],
        "unexpected API inventory: {items:?}"
    );

    // A private link in the chain hides the whole subtree: nothing under
    // `engine` may leak, under any path.
    let engine_mod = root.join("src/discovery/mod.rs");
    let text = std::fs::read_to_string(&engine_mod).unwrap();
    let private = text.replace("pub mod engine;", "mod engine;");
    assert_ne!(text, private, "twin edit did not apply");
    std::fs::write(&engine_mod, private).unwrap();
    let items = api::public_items(&root).unwrap();
    let paths: Vec<&str> = items.iter().map(|item| item.path.as_str()).collect();
    assert_eq!(
        paths,
        vec!["discovery", "inspect_system", "inspect_system::count"],
        "private subtree leaked: {items:?}"
    );
}

#[test]
fn api_omits_orphan_files() {
    // `hidden.rs` is never declared: not crate code, not API.
    let root = stage_fixture("api_orphan");
    let items = api::public_items(&root).unwrap();
    let paths: Vec<&str> = items.iter().map(|item| item.path.as_str()).collect();
    assert_eq!(paths, vec!["visible"], "orphan leaked: {items:?}");
}

#[test]
fn api_hides_private_inline_subtree() {
    // A `pub` declaration under a private inline ancestor is not
    // externally reachable: the file's items stay out of the inventory.
    let root = stage_fixture("api_inline_priv");
    let items = api::public_items(&root).unwrap();
    let paths: Vec<&str> = items.iter().map(|item| item.path.as_str()).collect();
    assert_eq!(paths, vec!["visible"], "private subtree leaked: {items:?}");
}

#[test]
fn api_resolves_path_on_inline() {
    // `#[path]` on an inline module sets the directory base for nested
    // declarations (the Rust Reference combining example): the items
    // land under `thread::local_data`, exactly as the compiler sees it.
    let root = stage_fixture("api_pathinline");
    let items = api::public_items(&root).unwrap();
    let paths: Vec<&str> = items.iter().map(|item| item.path.as_str()).collect();
    assert_eq!(
        paths,
        vec!["thread", "thread::local_data", "thread::local_data::secret"],
        "unexpected API inventory: {items:?}"
    );
    let secret = items
        .iter()
        .find(|item| item.path == "thread::local_data::secret")
        .unwrap();
    assert_eq!(secret.kind, "fn", "{secret:?}");
    assert!(secret.file.ends_with("tls.rs"), "{secret:?}");
}

#[test]
fn api_resolves_path_file_children() {
    // A `#[path]`-loaded file owns plain children as siblings
    // (`mod.rs`-like), not under a stem directory.
    let root = stage_fixture("api_pathchild");
    let items = api::public_items(&root).unwrap();
    let paths: Vec<&str> = items.iter().map(|item| item.path.as_str()).collect();
    assert_eq!(
        paths,
        vec!["foo", "foo::bar", "foo::bar::secret"],
        "unexpected API inventory: {items:?}"
    );
}

#[test]
fn api_without_crate_root_is_a_usage_error() {
    // The `layers` fixture has no `lib.rs`/`main.rs`: without a root there
    // is no tree to be reachable in, so the exact inventory refuses.
    let root = stage_fixture("layers");
    let error = api::public_items(&root).unwrap_err();
    assert!(
        error.to_string().contains("no crate root"),
        "unexpected error: {error}"
    );
}
