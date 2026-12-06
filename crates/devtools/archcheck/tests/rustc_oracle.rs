// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Compiler oracle: rustc decides fixture validity and public-path
//! resolution; archcheck's answer must equal rustc's exactly.
//!
//! Every review reproduction lives here as a fixture. For each case
//! the harness (1) compiles the fixture with rustc (edition 2024,
//! crate-type lib, scanned `--cfg` features) and asserts the
//! declared validity, (2) proves each [`Subject`] with a probe crate
//! (present paths must resolve publicly, absent paths must fail),
//! and (3) asserts archcheck returns the same verdict with the same
//! typed records. Moves cases compile each side as a crate root
//! (with `--cfg test`, matching staging) and assert the exact
//! typed [`MoveReport`](p11scope_archcheck::moves::MoveReport).
//!
//! Deliberately outside rustc-validity: fixtures using nightly-only
//! syntax rustc-stable cannot decide (`ox_dead_trait_alias`,
//! E0658) live as plain behavior tests, and unresolved derives
//! (`ox_unresolved_derive`) pin the no-proc-macro-server boundary.
//! Both are documented, not silent.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use p11scope_archcheck::{ArchError, RefusalKind, api, moves};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn workdir(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "archcheck-oracle-{label}-{}-{id}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn stage_fixture(name: &str, dir: &Path) -> PathBuf {
    let root = dir.join(name);
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    copy_dir(&src, &root);
    root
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

fn rustc() -> String {
    std::env::var("P11_ORACLE_RUSTC").unwrap_or_else(|_| "rustc".to_owned())
}

/// `--cfg` flags scanned from every fixture source: `feature = "x"`
/// mentions (including `r#feature` keys), mirroring the loader's
/// feature union. A superset is harmless to rustc; a miss would fail
/// loudly below.
fn scan_cfgs(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).unwrap();
        for entry in entries {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|ext| ext != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            out.extend(scan_features(&text));
        }
    }
    out.sort();
    out.dedup();
    out
}

fn scan_features(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let rest = &text[index..];
        let Some(offset) = rest.find("feature") else {
            break;
        };
        let mut cursor = index + offset + "feature".len();
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if bytes.get(cursor) != Some(&b'=') {
            index = cursor;
            continue;
        }
        cursor += 1;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if bytes.get(cursor) != Some(&b'"') {
            index = cursor;
            continue;
        }
        cursor += 1;
        let start = cursor;
        while cursor < bytes.len() && bytes[cursor] != b'"' {
            cursor += 1;
        }
        if cursor >= bytes.len() {
            break;
        }
        out.push(format!("feature=\"{}\"", &text[start..cursor]));
        index = cursor + 1;
    }
    out
}

/// Compile `entry` as a lib crate; returns (success, log). The rlib
/// keeps the conventional `lib` prefix: rustc refuses `--extern`
/// paths without it.
fn rustc_lib(entry: &Path, crate_name: &str, cfgs: &[String], out_dir: &Path, tag: &str) -> (bool, String) {
    let rlib = out_dir.join(format!("lib{tag}.rlib"));
    let log_path = out_dir.join(format!("{tag}.rustc.log"));
    let mut command = Command::new(rustc());
    command
        .arg("--edition=2024")
        .arg("--crate-type=rlib")
        .arg("--crate-name")
        .arg(crate_name)
        .arg("--color=never");
    for cfg in cfgs {
        command.arg("--cfg").arg(cfg);
    }
    let output = command
        .arg(entry)
        .arg("-o")
        .arg(&rlib)
        .output()
        .unwrap_or_else(|error| panic!("cannot run rustc: {error}"));
    let log = format!(
        "# rustc {}\n{}",
        entry.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::write(&log_path, &log).unwrap();
    (output.status.success(), log)
}

/// Compile one probe crate against `rlib`; returns success.
fn rustc_probe(source: &str, rlib: &Path, crate_name: &str, out_dir: &Path, tag: &str) -> bool {
    let probe = out_dir.join(format!("{tag}.rs"));
    std::fs::write(&probe, source).unwrap();
    let output = Command::new(rustc())
        .arg("--edition=2024")
        .arg("--color=never")
        .arg("--extern")
        .arg(format!("{crate_name}={}", rlib.display()))
        .arg(&probe)
        .arg("-o")
        .arg(out_dir.join(format!("{tag}.probe")))
        .output()
        .unwrap_or_else(|error| panic!("cannot run rustc: {error}"));
    let log = format!(
        "# probe {tag}\n{source}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::write(out_dir.join(format!("{tag}.probe.log")), &log).unwrap();
    if !output.status.success() {
        eprintln!("{log}");
    }
    output.status.success()
}

/// One rustc-decided path claim.
struct Subject {
    path: &'static str,
    kind: &'static str,
    /// rustc: the path resolves publicly. archcheck must agree.
    present: bool,
    /// Extra archcheck-side pin on the row's signature, if any.
    signature_contains: Option<&'static str>,
}

/// Probe template per api kind. Panics on kinds the oracle cannot
/// probe (trait methods need a Self type; keep them out of fixtures
/// and pin them with exact-paths tests instead).
fn probe_source(crate_name: &str, subjects: &[(&Subject, usize)], present: bool) -> String {
    let mut uses = String::new();
    let mut body = String::new();
    for (subject, index) in subjects {
        let full = format!("{crate_name}::{}", subject.path);
        match subject.kind {
            "struct" | "enum" | "union" | "trait" | "type" | "mod" | "use" | "extern-crate" => {
                uses.push_str(&format!("use {full} as _p{index};\n"));
            }
            "fn" | "method" | "const" | "static" | "assoc-const" => {
                body.push_str(&format!("fn _p{index}() {{ let _ = {full}; }}\n"));
            }
            "macro" => {
                body.push_str(&format!("fn _p{index}() {{ {full}!(); }}\n"));
            }
            other => panic!("oracle cannot probe kind {other} (present={present})"),
        }
    }
    format!("{uses}fn main() {{}}\n{body}")
}

struct ApiCase {
    fixture: &'static str,
    rustc_valid: bool,
    /// Expected archcheck refusal for invalid fixtures.
    expect_err: Option<RefusalKind>,
    subjects: &'static [Subject],
}

fn run_api(case: &ApiCase) {
    let dir = workdir(case.fixture);
    let root = stage_fixture(case.fixture, &dir);
    let mut cfgs = scan_cfgs(&root);
    cfgs.sort();
    let (valid, log) = rustc_lib(
        &root.join("src/lib.rs"),
        case.fixture,
        &cfgs,
        &dir,
        "fixture",
    );
    assert_eq!(
        valid, case.rustc_valid,
        "rustc validity changed for {}:\n{log}",
        case.fixture
    );
    let items = api::public_items(&root);
    let Some(expected) = &case.expect_err else {
        let items = items.unwrap_or_else(|error| panic!("archcheck refused valid {}: {error:?}", case.fixture));
        return check_subjects(case, &dir, &items);
    };
    match &items {
        Err(ArchError::Unsupported { kind, .. }) => assert_eq!(
            kind, expected,
            "wrong refusal kind for {}: {items:?}",
            case.fixture
        ),
        other => panic!("expected refusal for {}: {other:?}", case.fixture),
    }
}

fn check_subjects(case: &ApiCase, dir: &Path, items: &[p11scope_archcheck::api::ApiItem]) {
    let rlib = dir.join("libfixture.rlib");
    // Invalid fixtures build no rlib, so their subjects prove
    // nothing about rustc; the archcheck rows below still pin.
    // A missing rlib for a VALID fixture is a harness bug.
    assert!(
        rlib.is_file() || !case.rustc_valid,
        "missing rlib for valid {}",
        case.fixture
    );
    // Pinned leniencies (invalid fixtures that list): no rlib, so
    // no rustc probes; the archcheck rows below still pin.
    if rlib.is_file() {
        let mut present = Vec::new();
        for (index, subject) in case.subjects.iter().enumerate() {
            if subject.present {
                present.push((subject, index));
            } else {
                // Absent paths probe alone: each must fail to resolve.
                let source = probe_source(case.fixture, &[(subject, index)], false);
                assert!(
                    !rustc_probe(&source, &rlib, case.fixture, dir, &format!("absent{index}")),
                    "{}: rustc resolved supposedly absent {}",
                    case.fixture, subject.path
                );
            }
        }
        if !present.is_empty() {
            let source = probe_source(case.fixture, &present, true);
            assert!(
                rustc_probe(&source, &rlib, case.fixture, dir, "present"),
                "{}: rustc failed a present path (see present.probe.log above)",
                case.fixture
            );
        }
    }
    for subject in case.subjects {
        let found = items.iter().find(|item| item.path == subject.path);
        match (subject.present, found) {
            (true, None) => panic!("{}: archcheck omits {}", case.fixture, subject.path),
            (false, Some(item)) => panic!(
                "{}: archcheck invents {} ({item:?})",
                case.fixture, subject.path
            ),
            (true, Some(item)) => {
                assert_eq!(
                    item.kind, subject.kind,
                    "{}: wrong kind for {}: {item:?}",
                    case.fixture, subject.path
                );
                if let Some(needle) = subject.signature_contains {
                    assert!(
                        item.signature.contains(needle),
                        "{}: wrong signature for {}: {item:?}",
                        case.fixture, subject.path
                    );
                }
            }
            (false, None) => {}
        }
    }
}

struct MovesCase {
    fixture: &'static str,
    files: &'static [&'static str],
    base_valid: bool,
    head_valid: bool,
    expect_err: Option<RefusalKind>,
    move_only: bool,
    items_base: usize,
    items_head: usize,
    missing: &'static [(&'static str, &'static str)],
    extra: &'static [(&'static str, &'static str)],
}

/// `(kind, name)` pairs from `missing`/`extra` description strings
/// (`kind name @ file:line [in path]`).
fn described(entries: &[String]) -> Vec<(String, String)> {
    entries
        .iter()
        .map(|entry| {
            let head = entry.split(" @").next().unwrap_or(entry);
            let mut words = head.split_whitespace();
            (
                words.next().unwrap_or("").to_owned(),
                words.next().unwrap_or("").to_owned(),
            )
        })
        .collect()
}

fn run_moves(case: &MovesCase) {
    let dir = workdir(case.fixture);
    let root = stage_fixture(case.fixture, &dir);
    for (side, expected) in [("base", case.base_valid), ("head", case.head_valid)] {
        for file in case.files {
            let mut cfgs = vec!["test".to_owned()];
            cfgs.extend(scan_cfgs(&root.join(side)));
            let (valid, log) = rustc_lib(
                &root.join(side).join(file),
                case.fixture,
                &cfgs,
                &dir,
                &format!("{side}-{}", file.replace('/', "_")),
            );
            assert_eq!(
                valid, expected,
                "rustc validity changed for {}/{side}/{file}:\n{log}",
                case.fixture
            );
        }
    }
    let files: Vec<PathBuf> = case.files.iter().map(PathBuf::from).collect();
    let report = moves::verify(&root.join("base"), &root.join("head"), &files);
    let Some(expected) = &case.expect_err else {
        let report = report.unwrap_or_else(|error| {
            panic!("moves refused {}/{}: {error:?}", case.fixture, case.files.join(","))
        });
        assert_eq!(
            report.is_move_only(),
            case.move_only,
            "wrong verdict for {}: {report:?}",
            case.fixture
        );
        assert_eq!(report.items_base, case.items_base, "{report:?}");
        assert_eq!(report.items_head, case.items_head, "{report:?}");
        assert!(report.changed.is_empty(), "{report:?}");
        let missing = described(&report.missing);
        let extra = described(&report.extra);
        assert_eq!(
            missing,
            case.missing
                .iter()
                .map(|(kind, name)| (kind.to_string(), name.to_string()))
                .collect::<Vec<_>>(),
            "{report:?}"
        );
        assert_eq!(
            extra,
            case.extra
                .iter()
                .map(|(kind, name)| (kind.to_string(), name.to_string()))
                .collect::<Vec<_>>(),
            "{report:?}"
        );
        return;
    };
    match &report {
        Err(ArchError::Unsupported { kind, .. }) => assert_eq!(
            kind, expected,
            "wrong refusal kind for {}: {report:?}",
            case.fixture
        ),
        other => panic!("expected refusal for {}: {other:?}", case.fixture),
    }
}

macro_rules! api_case {
    ($name:ident, $fixture:literal, $valid:literal, $err:expr, [$($path:literal $kind:literal $present:literal),* $(,)?]) => {
        #[test]
        fn $name() {
            run_api(&ApiCase {
                fixture: $fixture,
                rustc_valid: $valid,
                expect_err: $err,
                subjects: &[$(Subject {
                    path: $path,
                    kind: $kind,
                    present: $present,
                    signature_contains: None,
                }),*],
            });
        }
    };
}

macro_rules! moves_case {
    ($name:ident, $fixture:literal, [$($file:literal),* $(,)?], $base:literal, $head:literal, $err:expr, $move_only:literal, $items_base:literal, $items_head:literal, [$($mkind:literal $mname:literal),* $(,)?], [$($ekind:literal $ename:literal),* $(,)?]) => {
        #[test]
        fn $name() {
            run_moves(&MovesCase {
                fixture: $fixture,
                files: &[$($file),*],
                base_valid: $base,
                head_valid: $head,
                expect_err: $err,
                move_only: $move_only,
                items_base: $items_base,
                items_head: $items_head,
                missing: &[$(($mkind, $mname)),*],
                extra: &[$(($ekind, $ename)),*],
            });
        }
    };
}

api_case!(
    oracle_rawcfg_use,
    "ox_rawcfg_use",
    true,
    None,
    [
        "target" "fn" true,
        "raw_alias" "use" true,
        "plain_alias" "use" true,
    ]
);

api_case!(
    oracle_rawcfg_fn,
    "ox_rawcfg_fn",
    true,
    None,
    [
        "raw_unix" "fn" true,
        "raw_any_unix" "fn" true,
        "plain" "fn" true,
        "Anchor" "struct" true,
        "Anchor::pinned" "method" true,
        "Anchor::dropped" "method" false,
    ]
);

api_case!(
    oracle_rawcfg_all,
    "ox_rawcfg_all",
    true,
    None,
    ["raw_all_unix" "fn" true, "plain" "fn" true,]
);

api_case!(
    oracle_rawcfg_not,
    "ox_rawcfg_not",
    true,
    None,
    ["raw_not_empty" "fn" true, "plain" "fn" true,]
);

api_case!(
    oracle_rawfeature,
    "ox_rawfeature",
    true,
    None,
    ["gated" "fn" true, "plain" "fn" true,]
);

api_case!(
    oracle_malformed_item,
    "ox_malformed_item",
    false,
    Some(RefusalKind::InvalidCfg),
    []
);

api_case!(
    oracle_malformed_mod,
    "ox_malformed_mod",
    false,
    Some(RefusalKind::InvalidCfg),
    []
);

api_case!(
    oracle_file_inner_badcfg,
    "ox_file_inner_badcfg",
    false,
    Some(RefusalKind::InvalidCfg),
    []
);

api_case!(
    oracle_file_inner_deadcfg,
    "ox_file_inner_deadcfg",
    true,
    None,
    ["child" "mod" false, "child::hidden" "fn" false,]
);

api_case!(
    oracle_recursive_macro,
    "ox_recursive_macro",
    true,
    None,
    ["target" "fn" true, "alias" "use" true,]
);

api_case!(
    oracle_macro_mod_use,
    "ox_macro_mod_use",
    true,
    None,
    [
        "target" "fn" true,
        "generated" "mod" true,
        "generated::alias" "use" true,
    ]
);

api_case!(
    oracle_macro_scope,
    "ox_macro_scope",
    true,
    None,
    [
        "live" "fn" true,
        "exported" "macro" true,
        "local" "macro" false,
    ]
);

api_case!(
    oracle_block_mod,
    "ox_block_mod",
    true,
    None,
    [
        "good" "fn" true,
        "wrapper" "fn" true,
        "m" "mod" false,
        "m::g" "fn" false,
        "inner" "fn" false,
        "alias" "use" false,
    ]
);

api_case!(
    oracle_raw_use_name,
    "ox_raw_use_name",
    true,
    None,
    [
        "r#match" "fn" true,
        "m" "mod" true,
        "m::r#match" "use" true,
    ]
);

api_case!(
    oracle_nested_builtin,
    "ox_nested_builtin",
    true,
    None,
    [
        "ObjectHandle" "struct" true,
        "good" "fn" true,
    ]
);

api_case!(
    oracle_body_user_macro_fail,
    "ox_body_user_macro_fail",
    false,
    Some(RefusalKind::UnresolvedMacro),
    []
);

api_case!(
    oracle_body_compile_error,
    "ox_body_compile_error",
    false,
    None,
    ["good" "fn" true,]
);

api_case!(
    oracle_item_compile_error,
    "ox_item_compile_error",
    false,
    Some(RefusalKind::UnresolvedMacro),
    []
);

api_case!(
    oracle_shadow_builtin_fail,
    "ox_shadow_builtin_fail",
    false,
    Some(RefusalKind::UnresolvedMacro),
    []
);

api_case!(
    oracle_pathed_macro_fail,
    "ox_pathed_macro_fail",
    false,
    Some(RefusalKind::UnresolvedMacro),
    []
);

api_case!(
    oracle_reexport_chain,
    "ox_reexport_chain",
    true,
    None,
    [
        "inner" "mod" true,
        "inner::deep" "fn" true,
        "facade" "mod" true,
        "facade::inner" "use" true,
        "facade::deep" "use" true,
    ]
);

api_case!(
    oracle_priv_broken_use,
    "ox_priv_broken_use",
    false,
    None,
    ["good" "fn" true,]
);

api_case!(
    oracle_dead_twin_use,
    "ox_dead_twin_use",
    true,
    None,
    [
        "y" "fn" true,
        "imp" "mod" true,
        "imp::unix_alias" "use" true,
        "imp::win_alias" "use" false,
    ]
);

api_case!(
    oracle_dead_twin_priv,
    "ox_dead_twin_priv",
    true,
    None,
    ["y" "fn" true, "imp" "mod" true, "imp::alias" "use" true,]
);

api_case!(
    oracle_dead_macro_export,
    "ox_dead_macro_export",
    true,
    None,
    ["live" "fn" true, "m" "macro" false,]
);

api_case!(
    oracle_dead_twin_rest,
    "ox_dead_twin_rest",
    true,
    None,
    [
        "live" "fn" true,
        "live_std" "extern-crate" true,
        "dead_std" "extern-crate" false,
    ]
);

api_case!(
    oracle_raw_attr_cfg,
    "ox_raw_attr_cfg",
    true,
    None,
    [
        "target" "fn" true,
        "raw_attr_alias" "use" true,
        "raw_attr_dead" "use" false,
    ]
);

api_case!(
    oracle_raw_path_mod,
    "ox_raw_path_mod",
    true,
    None,
    ["inner" "mod" true, "inner::deep" "fn" true,]
);

api_case!(
    oracle_missing_use,
    "ox_missing_use",
    false,
    Some(RefusalKind::UnresolvedImport),
    []
);

api_case!(
    oracle_unresolved_macro,
    "ox_unresolved_macro",
    false,
    Some(RefusalKind::UnresolvedMacro),
    []
);

api_case!(
    oracle_macro_no_match,
    "ox_macro_no_match",
    false,
    Some(RefusalKind::UnresolvedMacro),
    []
);

api_case!(
    oracle_cfgattr_macro_export,
    "ox_cfgattr_macro_export",
    true,
    None,
    ["live" "fn" true, "gated_macro" "macro" true,]
);

api_case!(
    oracle_raw_mod_foo,
    "ox_raw_mod_foo",
    true,
    None,
    [
        "target" "fn" true,
        "foo" "mod" true,
        "foo::inner_fn" "fn" true,
        "foo::inner_alias" "use" true,
        "aliased" "use" true,
    ]
);

api_case!(
    oracle_malformed_filemod,
    "ox_malformed_filemod",
    false,
    Some(RefusalKind::InvalidCfg),
    []
);

api_case!(
    oracle_macro_use_dup,
    "ra_macro_use_dup",
    false,
    Some(RefusalKind::ContradictedImportVisibility),
    []
);

api_case!(
    oracle_text_expanded_dup,
    "ox_text_expanded_dup",
    false,
    Some(RefusalKind::ContradictedImportVisibility),
    []
);

api_case!(
    oracle_text_text_dup,
    "ox_text_text_dup",
    false,
    Some(RefusalKind::ContradictedImportVisibility),
    []
);

api_case!(
    oracle_glob_ambiguous,
    "ox_glob_ambiguous",
    true,
    None,
    [
        "a" "mod" true,
        "a::x" "fn" true,
        "b" "mod" true,
        "b::x" "fn" true,
        "x" "use" false,
    ]
);

api_case!(
    oracle_explicit_priv_reexport,
    "ox_explicit_priv_reexport",
    false,
    Some(RefusalKind::InvalidReexport),
    []
);

api_case!(
    oracle_e0603_glob,
    "ox_e0603_glob",
    true,
    None,
    [
        "m" "mod" true,
        "m::pub_fn" "fn" true,
        "m::priv_fn" "fn" false,
        "pub_fn" "use" true,
        "priv_fn" "use" false,
    ]
);

api_case!(
    oracle_include_inner,
    "ox_include_inner",
    false,
    Some(RefusalKind::InvalidCfg),
    []
);

api_case!(
    oracle_thread_local,
    "ox_thread_local",
    true,
    None,
    ["good" "fn" true, "SHARED" "static" true, "PRIVATE" "static" false,]
);

api_case!(
    oracle_thread_local_imported,
    "ox_thread_local_imported",
    true,
    None,
    ["good" "fn" true, "IMPORTED" "static" false,]
);

api_case!(
    oracle_macro_target_kinds,
    "ox_macro_target_kinds",
    true,
    None,
    [
        "inner" "mod" true,
        "inner::deep" "fn" true,
        "Choice" "enum" true,
        "helper" "macro" true,
        "mod_alias" "use" true,
        "picked" "use" true,
        "macro_alias" "use" true,
    ]
);

api_case!(
    oracle_cfg_dead_malformed,
    "ox_cfg_dead_malformed",
    true,
    None,
    ["good" "fn" true, "silent" "fn" false, "live_attr" "fn" true,]
);

api_case!(
    oracle_cfg_malformed_dead,
    "ox_cfg_malformed_dead",
    false,
    Some(RefusalKind::InvalidCfg),
    []
);

api_case!(
    oracle_e0254_use_extern,
    "ox_e0254_use_extern",
    false,
    Some(RefusalKind::ContradictedImportVisibility),
    []
);

api_case!(
    oracle_e0259_dup_extern,
    "ox_e0259_dup_extern",
    false,
    Some(RefusalKind::ContradictedImportVisibility),
    []
);

api_case!(
    oracle_e0260_mod_extern,
    "ox_e0260_mod_extern",
    false,
    Some(RefusalKind::ContradictedImportVisibility),
    []
);

api_case!(
    oracle_glob_extern_shadow,
    "ox_glob_extern_shadow",
    true,
    None,
    [
        "m" "mod" true,
        "m::Foo" "struct" true,
        "Foo" "extern-crate" true,
    ]
);

api_case!(
    oracle_dup_decl,
    "ox_dup_decl",
    false,
    Some(RefusalKind::DuplicateDefinition),
    []
);

api_case!(
    oracle_dup_cross_ns,
    "ox_dup_cross_ns",
    false,
    Some(RefusalKind::DuplicateDefinition),
    []
);

api_case!(
    oracle_dup_method,
    "ox_dup_method",
    false,
    Some(RefusalKind::DuplicateDefinition),
    []
);

api_case!(
    oracle_dup_trait_method,
    "ox_dup_trait_method",
    false,
    Some(RefusalKind::DuplicateDefinition),
    []
);

api_case!(
    oracle_anon_trait_const,
    "ox_anon_trait_const",
    false,
    Some(RefusalKind::DuplicateDefinition),
    []
);

api_case!(
    oracle_anon_impl_const,
    "ox_anon_impl_const",
    false,
    Some(RefusalKind::DuplicateDefinition),
    []
);

api_case!(
    oracle_e0255_use_decl,
    "ox_e0255_use_decl",
    false,
    Some(RefusalKind::ContradictedImportVisibility),
    []
);

api_case!(
    oracle_extern_priv_shadow,
    "ox_extern_priv_shadow",
    true,
    None,
    ["m" "mod" true, "m::Foo" "struct" true,]
);

api_case!(
    oracle_glob_priv_poison,
    "ox_glob_priv_poison",
    true,
    None,
    ["a" "mod" true, "b" "mod" true, "X" "use" false,]
);

api_case!(
    oracle_super_import,
    "ox_super_import",
    true,
    None,
    [
        "inner" "mod" true,
        "inner::deep" "fn" true,
        "inner::leaf" "mod" true,
        "inner::leaf::via_super" "use" true,
        "inner::leaf::via_root" "use" true,
        "target" "fn" true,
    ]
);

api_case!(
    oracle_explicit_shadows_glob,
    "ox_explicit_shadows_glob",
    true,
    None,
    ["m" "mod" true, "n" "mod" true, "x" "use" true,]
);

api_case!(
    oracle_include_dead_inner,
    "ox_include_dead_inner",
    true,
    None,
    [
        "good" "fn" true,
        "dead" "mod" false,
        "hidden" "fn" false,
        "smuggled" "use" false,
    ]
);

moves_case!(
    oracle_moves_rawcfg,
    "ox_moves_rawcfg",
    ["parent.rs"],
    true,
    true,
    None,
    false,
    3,
    2,
    ["fn" "moved"],
    []
);

moves_case!(
    oracle_moves_inner_badcfg,
    "ox_moves_inner_badcfg",
    ["parent.rs"],
    false,
    true,
    Some(RefusalKind::InvalidCfg),
    false,
    0,
    0,
    [],
    []
);

moves_case!(
    oracle_canon_raw_ident,
    "ox_canon_raw_ident",
    ["parent.rs"],
    true,
    true,
    None,
    true,
    2,
    2,
    [],
    []
);

#[test]
fn oracle_macro_namespaces() {
    // Same leaf in two namespaces: the public struct import lists
    // (struct signature proves which), the private value import does
    // not leak through (a value probe must fail).
    let case = ApiCase {
        fixture: "ox_macro_namespaces",
        rustc_valid: true,
        expect_err: None,
        subjects: &[
            Subject {
                path: "Foo",
                kind: "use",
                present: true,
                signature_contains: Some("struct"),
            },
            Subject {
                path: "types",
                kind: "mod",
                present: true,
                signature_contains: None,
            },
            Subject {
                path: "types::Foo",
                kind: "struct",
                present: true,
                signature_contains: None,
            },
            Subject {
                path: "vals",
                kind: "mod",
                present: true,
                signature_contains: None,
            },
            Subject {
                path: "vals::Foo",
                kind: "fn",
                present: true,
                signature_contains: None,
            },
        ],
    };
    run_api(&case);
    // The private value-namespace import must not resolve.
    let dir = workdir("ox_macro_namespaces_value");
    let root = stage_fixture("ox_macro_namespaces", &dir);
    let cfgs = scan_cfgs(&root);
    let (valid, _) = rustc_lib(
        &root.join("src/lib.rs"),
        "ox_macro_namespaces",
        &cfgs,
        &dir,
        "fixture",
    );
    assert!(valid);
    let rlib = dir.join("libfixture.rlib");
    let source = "fn _v() { let _ = ox_macro_namespaces::Foo; }\nfn main() {}\n";
    assert!(
        !rustc_probe(source, &rlib, "ox_macro_namespaces", &dir, "value-ns"),
        "rustc resolved the private value-namespace Foo"
    );
}

