// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Public-API tests (M0.3 step 1).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use p11scope_archcheck::{ArchError, api};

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
        "GLOBAL",
        "Alias",
        "Bits",
        "cst",
        "later",
        "ffi",
        "risky",
        "Wrap",
        "Wrap::unwrap",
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
    // Function signatures exclude attributes (even doc comments) and
    // bodies, byte for byte.
    assert_eq!(top.signature, "fn top ( level : u32 ) -> u32", "{top:?}");
    let method = items
        .iter()
        .find(|item| item.path == "Pub::method")
        .unwrap();
    assert_eq!(method.kind, "method", "{method:?}");
    assert_eq!(
        method.signature, "fn method ( & self ) -> u32",
        "{method:?}"
    );
    let helper = items
        .iter()
        .find(|item| item.path == "inner::Helper")
        .unwrap();
    assert_eq!(helper.kind, "struct", "{helper:?}");
    assert!(helper.file.ends_with("inner.rs"), "{helper:?}");
    // Whole-item signatures keep outer doc comments; function
    // signatures render every qualifier from source.
    let strukt = items.iter().find(|item| item.path == "Pub").unwrap();
    assert_eq!(strukt.kind, "struct", "{strukt:?}");
    assert!(
        strukt.signature.contains("/// A public struct."),
        "doc comment dropped: {}",
        strukt.signature
    );
    for (path, kind) in [
        ("Bits", "union"),
        ("GLOBAL", "static"),
        ("Alias", "type"),
        ("Wrap", "struct"),
        ("Wrap::unwrap", "method"),
    ] {
        let item = items.iter().find(|item| item.path == path).unwrap();
        assert_eq!(item.kind, kind, "{item:?}");
    }
    for (path, signature) in [
        ("cst", "const fn cst ( ) -> u32"),
        ("later", "async fn later ( )"),
        ("ffi", "extern \"C\" fn ffi ( )"),
        (
            "risky",
            "fn risky < T > ( value : T ) -> T where T : Clone ,",
        ),
        ("Wrap::unwrap", "fn unwrap ( self ) -> T"),
    ] {
        let item = items.iter().find(|item| item.path == path).unwrap();
        assert_eq!(item.signature, signature, "{item:?}");
    }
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

    // Module rows anchor at their declaration site in the deepest
    // declaring file (the `#[path]` declaration counts its
    // attribute line, like every attributed item).
    let root = stage_fixture("api_nested");
    let items = api::public_items(&root).unwrap();
    for (path, file, line) in [
        ("discovery::engine", "discovery/mod.rs", 5),
        ("discovery::engine::inventory", "discovery/engine.rs", 5),
    ] {
        let item = items.iter().find(|item| item.path == path).unwrap();
        assert_eq!(item.kind, "mod", "{item:?}");
        assert!(item.file.ends_with(file), "{item:?}");
        assert_eq!(item.line, line, "{item:?}");
    }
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
    match &error {
        ArchError::Usage(message) => assert_eq!(
            message,
            &format!(
                "api: no crate root (src/lib.rs or src/main.rs) under {}",
                root.display()
            ),
            "unexpected usage error: {error:?}"
        ),
        other => panic!("expected Usage, got {other:?}"),
    }
}

#[test]
fn api_renders_qualifiers_comments_and_side_pass_items() {
    // Shapes the real tree never shows, so the differential prover
    // cannot pin them: qualifier spellings in signatures, the
    // doc-comment keep/drop rules, trait aliases, `extern crate`
    // renames, anonymous constants, and the silent skip of a glob in
    // a configuration-inactive module.
    let root = stage_fixture("api_render");
    let items = api::public_items(&root).unwrap();
    let paths: Vec<&str> = items.iter().map(|item| item.path.as_str()).collect();
    for expected in [
        "async_thing",
        "unsafe_thing",
        "extern_thing",
        "DOC_KEPT",
        "DOC_DROPPED4",
        "DOC_KEPT_BLOCK",
        "DOC_DROPPED_BLOCK",
        "DOC_DROPPED_LINE",
        "DOC_DROPPED_PLAIN",
        "AliasKept",
        "core_kept",
        "_",
    ] {
        assert!(
            paths.contains(&expected),
            "missing {expected}; got {paths:?}"
        );
    }
    for absent in ["AliasDropped", "alloc_dropped", "win"] {
        assert!(
            !paths.iter().any(|path| path.contains(absent)),
            "unexpected {absent} leaked; got {paths:?}"
        );
    }
    // Renames list under the new name only, never the original.
    for absent in ["core", "alloc"] {
        assert!(
            !paths.iter().any(|path| path == &absent),
            "unrenamed {absent} leaked; got {paths:?}"
        );
    }
    let sig_of = |path: &str| {
        items
            .iter()
            .find(|item| item.path == path)
            .unwrap_or_else(|| panic!("missing {path}; got {paths:?}"))
            .signature
            .clone()
    };
    assert!(
        sig_of("async_thing").starts_with("async fn async_thing"),
        "async qualifier lost: {:?}",
        sig_of("async_thing")
    );
    assert!(
        sig_of("unsafe_thing").starts_with("unsafe fn unsafe_thing"),
        "unsafe qualifier lost: {:?}",
        sig_of("unsafe_thing")
    );
    assert!(
        sig_of("extern_thing").starts_with("extern \"C\" fn extern_thing"),
        "abi lost: {:?}",
        sig_of("extern_thing")
    );
    assert!(
        sig_of("DOC_KEPT").contains("Kept outer doc"),
        "outer doc dropped: {:?}",
        sig_of("DOC_KEPT")
    );
    assert!(
        !sig_of("DOC_DROPPED4").contains("four slashes"),
        "non-doc comment kept: {:?}",
        sig_of("DOC_DROPPED4")
    );
    assert!(
        sig_of("DOC_KEPT_BLOCK").contains("Kept block doc"),
        "block doc dropped: {:?}",
        sig_of("DOC_KEPT_BLOCK")
    );
    assert!(
        !sig_of("DOC_DROPPED_BLOCK").contains("three stars"),
        "non-doc block kept: {:?}",
        sig_of("DOC_DROPPED_BLOCK")
    );
    assert!(
        !sig_of("DOC_DROPPED_LINE").contains("plain line"),
        "plain comment kept: {:?}",
        sig_of("DOC_DROPPED_LINE")
    );
    assert!(
        !sig_of("DOC_DROPPED_PLAIN").contains("plain block"),
        "plain block kept: {:?}",
        sig_of("DOC_DROPPED_PLAIN")
    );
    let aliases: Vec<_> = items
        .iter()
        .filter(|item| item.path == "AliasKept")
        .collect();
    assert_eq!(aliases.len(), 1, "trait alias duplicated: {items:?}");
    assert_eq!(aliases[0].kind, "trait-alias", "{:?}", aliases[0]);
    let externed = items.iter().find(|item| item.path == "core_kept").unwrap();
    assert_eq!(externed.kind, "extern-crate", "{externed:?}");
    let blank = items.iter().find(|item| item.path == "_").unwrap();
    assert_eq!(blank.kind, "const", "{blank:?}");
    for item in &items {
        assert!(
            std::path::Path::new(&item.file).is_absolute(),
            "relative display path: {item:?}"
        );
    }
}

#[test]
fn api_single_file_unions_mentioned_features() {
    // A lone file names its own features, like every excerpt side: a
    // feature-gated item lists, and every item displays the passed
    // path.
    let dir = std::env::temp_dir().join(format!(
        "archcheck-api-single-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("one.rs");
    std::fs::write(
        &file,
        "#[cfg(feature = \"x\")]\npub fn gated() -> u32 {\n    1\n}\n",
    )
    .unwrap();
    let items = api::public_items(&file).unwrap();
    let paths: Vec<&str> = items.iter().map(|item| item.path.as_str()).collect();
    assert_eq!(paths, vec!["gated"], "unexpected API: {items:?}");
    assert_eq!(items[0].file, file.display().to_string(), "{:?}", items[0]);
}
