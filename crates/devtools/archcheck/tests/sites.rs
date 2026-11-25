// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Call-site and allow-attribute tests (M0.3 step 1).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use p11scope_archcheck::sites;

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
fn sites_finds_calls_by_path_suffix_and_allow_attributes() {
    let root = stage_fixture("sites");
    let src = root.join("src");

    let reads = sites::calls_of(&src, "std::fs::read").unwrap();
    assert_eq!(reads.len(), 4, "{reads:?}");
    let contexts: Vec<&str> = reads.iter().map(|site| site.context.as_str()).collect();
    assert!(contexts.contains(&"load"), "{reads:?}");
    assert!(contexts.contains(&"raw"), "{reads:?}");
    // One direct call plus one nested inside `assert_eq!`.
    assert_eq!(
        contexts.iter().filter(|name| **name == "checked").count(),
        2,
        "{reads:?}"
    );

    // A shorter suffix matches at a segment boundary too.
    let short = sites::calls_of(&src, "fs::read").unwrap();
    assert_eq!(short.len(), 4, "{short:?}");

    // `read_to_string` is a different last segment and must not match.
    let texts = sites::calls_of(&src, "read_to_string").unwrap();
    assert_eq!(texts.len(), 1, "{texts:?}");
    assert_eq!(texts[0].context, "load_text", "{texts:?}");

    // A bare name matches a method call.
    let joins = sites::calls_of(&src, "join").unwrap();
    assert_eq!(joins.len(), 1, "{joins:?}");
    assert_eq!(joins[0].context, "wait_for", "{joins:?}");

    // A trailing `!` matches macro invocations (the C2 reader re-listing),
    // including one nested inside another macro's tokens.
    let macros = sites::calls_of(&src, "include_str!").unwrap();
    assert_eq!(macros.len(), 2, "{macros:?}");
    assert_eq!(macros[0].context, "embedded", "{macros:?}");
    assert!(macros[0].text.contains("a.rs"), "{macros:?}");
    assert_eq!(macros[1].context, "nested_macro", "{macros:?}");
    assert!(macros[1].text.contains("b.rs"), "{macros:?}");

    let missing = sites::calls_of(&src, "no::such::call").unwrap();
    assert!(missing.is_empty(), "{missing:?}");

    let allows = sites::allow_attrs(&src, "clippy::disallowed_methods").unwrap();
    assert_eq!(allows.len(), 1, "{allows:?}");
    assert_eq!(allows[0].context, "raw", "{allows:?}");
    assert!(allows[0].text.contains("disallowed_methods"), "{allows:?}");

    let dead = sites::allow_attrs(&src, "dead_code").unwrap();
    assert_eq!(dead.len(), 1, "{dead:?}");
    assert_eq!(dead[0].context, "unused", "{dead:?}");

    for site in reads.iter().chain(allows.iter()) {
        assert!(site.line > 0, "{site:?}");
        assert!(site.file.ends_with(".rs"), "{site:?}");
    }
}
