//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Refusal paths of `scripts/check-callers.py`: broken facts, an
//! unusable `P11_CALL_EXTRACT`, and the extractor-run timeout must
//! fail loudly (nonzero + refusal lines), never silently or with a
//! Python traceback.

use std::path::PathBuf;
use std::process::Command;

fn script_and_root() -> (PathBuf, PathBuf) {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = manifest.join("scripts").join("check-callers.py");
    let root = manifest
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    (script, root)
}

fn combined_of(out: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Scratch dir removed on drop, on every exit path.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn create(tag: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("p11-negatives-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("scratch dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn emit_records_refuses_broken_facts() {
    let (script, root) = script_and_root();
    let out = Command::new("timeout")
        .arg("900")
        .arg("python3")
        .arg("-I")
        .arg(&script)
        .arg("--emit-records")
        .arg("--facts")
        .arg("/nonexistent-facts-zz.json")
        .arg(&root)
        .output()
        .expect("run check-callers.py");
    let combined = combined_of(&out);
    assert_eq!(
        out.status.code(),
        Some(1),
        "broken facts must refuse with exit 1, got:\n{combined}"
    );
    assert!(
        combined.contains("--facts unreadable"),
        "typed facts refusal must print, got:\n{combined}"
    );
    assert!(
        combined.contains("FAIL"),
        "refusal lines must print, got:\n{combined}"
    );
    assert!(
        !combined.contains("Traceback"),
        "typed refusal, not a traceback, got:\n{combined}"
    );
}

#[test]
fn bogus_p11_call_extract_refuses() {
    let (script, root) = script_and_root();
    // Three preflight shapes, each killing one conjunct: a missing path
    // (isfile false), a directory (isfile false while X_OK is true),
    // and a non-executable regular file (isfile true, X_OK false).
    let scratch = TempDir::create("preflight");
    let dir_case = scratch.path.join("sub");
    std::fs::create_dir(&dir_case).expect("case dir");
    let file_case = scratch.path.join("plain");
    std::fs::write(&file_case, "not executable\n").expect("case file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perm = std::fs::metadata(&file_case)
            .expect("case stat")
            .permissions();
        perm.set_mode(0o644);
        std::fs::set_permissions(&file_case, perm).expect("chmod case");
    }
    for (tag, path) in [
        ("nonexistent", PathBuf::from("/nonexistent-call-extract-zz")),
        ("directory", dir_case),
        ("non-executable", file_case),
    ] {
        let out = Command::new("timeout")
            .arg("900")
            .arg("python3")
            .arg("-I")
            .arg(&script)
            .arg("--emit-records")
            .arg(&root)
            .env("P11_CALL_EXTRACT", &path)
            .output()
            .expect("run check-callers.py");
        let combined = combined_of(&out);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{tag}: bogus P11_CALL_EXTRACT must refuse with exit 1, got:\n{combined}"
        );
        assert!(
            combined.contains("is not an executable file"),
            "{tag}: typed preflight refusal must print, got:\n{combined}"
        );
        assert!(
            combined.contains("call-extract refused"),
            "{tag}: refusal must carry the typed prefix, got:\n{combined}"
        );
        assert!(
            combined.contains(&format!("'{}'", path.display())),
            "{tag}: refusal must name the bogus path, got:\n{combined}"
        );
        assert!(
            !combined.contains("cannot run"),
            "{tag}: must fail at preflight, not at exec, got:\n{combined}"
        );
        assert!(
            !combined.contains("call-extract failed"),
            "{tag}: must fail at preflight, not at extract, got:\n{combined}"
        );
        assert!(
            combined.contains("FAIL"),
            "{tag}: refusal lines must print, got:\n{combined}"
        );
        assert!(
            !combined.contains("Traceback"),
            "{tag}: typed refusal, not a traceback, got:\n{combined}"
        );
    }
}

#[test]
fn extractor_run_timeout_refuses() {
    let (script, root) = script_and_root();
    let scratch = TempDir::create("hang");
    let stub = scratch.path.join("hang.sh");
    std::fs::write(&stub, "#!/bin/sh\nexec sleep 300\n").expect("write stub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perm = std::fs::metadata(&stub).expect("stub stat").permissions();
        perm.set_mode(0o755);
        std::fs::set_permissions(&stub, perm).expect("chmod stub");
    }
    let out = Command::new("timeout")
        .arg("900")
        .arg("python3")
        .arg("-I")
        .arg(&script)
        .arg("--emit-records")
        .arg(&root)
        .env("P11_CALL_EXTRACT", &stub)
        .env("P11_CALL_EXTRACT_TIMEOUT", "5")
        .output()
        .expect("run check-callers.py");
    let combined = combined_of(&out);
    assert_eq!(
        out.status.code(),
        Some(1),
        "timed-out extractor must refuse with exit 1, got:\n{combined}"
    );
    assert!(
        combined.contains("extractor run timed out"),
        "typed timeout refusal must print, got:\n{combined}"
    );
    assert!(
        combined.contains("call-extract refused"),
        "refusal must carry the typed prefix, got:\n{combined}"
    );
    assert!(
        combined.contains("FAIL"),
        "refusal lines must print, got:\n{combined}"
    );
    assert!(
        !combined.contains("Traceback"),
        "typed refusal, not a traceback, got:\n{combined}"
    );
}

/// Scratch lane root with a fake tool tree: real `CALLERS.md`/`MIRRORS.toml`
/// copies (so header parsing succeeds) plus a tool dir whose binary is
/// NEWER than its sources. Removed on drop, on every exit path.
struct FakeRoot {
    root: PathBuf,
}

impl FakeRoot {
    fn create(tag: &str) -> Self {
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root =
            std::env::temp_dir().join(format!("p11-fakeroot-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&root);
        let lane = root.join("crates/shared/scopekit-procfs");
        std::fs::create_dir_all(lane.join("scripts")).expect("fake lane dir");
        std::fs::copy(manifest.join("CALLERS.md"), lane.join("CALLERS.md"))
            .expect("copy CALLERS.md");
        std::fs::copy(manifest.join("MIRRORS.toml"), lane.join("MIRRORS.toml"))
            .expect("copy MIRRORS.toml");
        let tool = root.join("crates/devtools/call-extract");
        std::fs::create_dir_all(tool.join("src")).expect("fake src dir");
        std::fs::create_dir_all(tool.join("target/debug")).expect("fake target dir");
        std::fs::write(tool.join("Cargo.toml"), "[package]\nname = \"zz\"\n")
            .expect("fake manifest");
        std::fs::write(tool.join("src/x.rs"), "fn main() {}\n").expect("fake src");
        // Every DEVTOOLS_READS key needs a fake file with its enclosing
        // fn(s): the stub extractor below emits one canned call per key
        // at a line inside the matching fn. (tool, file, fns with body
        // lines; each fn body is 8 lines so canned lines 4..7 land
        // inside.)
        for (dir, file, fns) in [
            ("cutscan", "lib.rs", vec!["depcheck", "parse"]),
            ("cutscan", "main.rs", vec!["main", "read_allowlist"]),
            (
                "cutscan",
                "mods.rs",
                vec![
                    "canon_path",
                    "check_scanner_census",
                    "closure_files_lenient",
                    "collect_lenient",
                    "display_path",
                ],
            ),
            ("movecheck", "fmtnorm.rs", vec!["resolve_from"]),
            ("movecheck", "lib.rs", vec!["read_source"]),
            (
                "split-tool",
                "dispatch.rs",
                vec!["run", "split_child_items"],
            ),
            ("regroup", "cargo.rs", vec!["resolve_span_file"]),
            ("regroup", "files.rs", vec!["rust_files"]),
            ("regroup", "lib.rs", vec!["read_text"]),
            ("regroup", "plan.rs", vec!["plan_with"]),
            (
                "regroup",
                "verify.rs",
                vec!["check_non_rust", "verify_files"],
            ),
        ] {
            let dir = root.join("crates/devtools").join(dir).join("src");
            std::fs::create_dir_all(&dir).expect("fake dev dir");
            let mut text = String::new();
            for name in fns {
                text.push_str(&format!(
                    "fn {name}() {{\n    let a = 1;\n    let b = 2;\n    let c = 3;\n    let d = 4;\n    let e = 5;\n    let f = 6;\n    let g = 7;\n}}\n"
                ));
            }
            std::fs::write(dir.join(file), text).expect("fake dev src");
        }
        let exe = tool.join("target/debug/call-extract");
        std::fs::write(&exe, "").expect("fake exe");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perm = std::fs::metadata(&exe).expect("exe stat").permissions();
            perm.set_mode(0o755);
            std::fs::set_permissions(&exe, perm).expect("chmod exe");
        }
        // Sources old, binary new: the "fresh" shape a fast path would skip.
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        for p in [tool.join("Cargo.toml"), tool.join("src/x.rs")] {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .open(&p)
                .expect("open src");
            f.set_modified(old).expect("age src");
        }
        Self { root }
    }
}

impl Drop for FakeRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A `cargo` shadow that logs its invocation and "succeeds" without
/// building anything. Removed on drop, on every exit path.
struct StubCargo {
    dir: PathBuf,
    log: PathBuf,
}

impl StubCargo {
    fn create(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("p11-stubcargo-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("stub dir");
        let log = dir.join("invoked.log");
        std::fs::write(
            dir.join("cargo"),
            format!("#!/bin/sh\necho invoked >> {}\nexit 0\n", log.display()),
        )
        .expect("write stub");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let stub = dir.join("cargo");
            let mut perm = std::fs::metadata(&stub).expect("stub stat").permissions();
            perm.set_mode(0o755);
            std::fs::set_permissions(&stub, perm).expect("chmod stub");
        }
        Self { dir, log }
    }

    fn path_with_stub(&self) -> std::ffi::OsString {
        let mut paths = vec![self.dir.clone()];
        if let Some(path) = std::env::var_os("PATH") {
            paths.extend(std::env::split_paths(&path));
        }
        std::env::join_paths(paths).expect("join PATH")
    }
}

impl Drop for StubCargo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn nested_build_consults_cargo_even_when_binary_is_fresh() {
    let (script, _root) = script_and_root();
    let fake = FakeRoot::create("fresh");
    let stub = StubCargo::create("fresh");
    let out = Command::new("timeout")
        .arg("900")
        .arg("python3")
        .arg("-I")
        .arg(&script)
        .arg("--emit-records")
        .arg(&fake.root)
        .env("PATH", stub.path_with_stub())
        .env_remove("P11_CALL_EXTRACT")
        .output()
        .expect("run check-callers.py");
    let combined = combined_of(&out);
    // The stub "build" leaves the fake binary in place, so the run
    // proceeds to execute it and refuses with the typed OSError line.
    // The killing signal is the stub log: on a fast-path checker cargo
    // is never consulted and the log does not exist.
    assert_eq!(
        out.status.code(),
        Some(1),
        "fake binary cannot execute, must refuse, got:\n{combined}"
    );
    assert!(
        combined.contains("cannot run"),
        "typed OSError refusal must print, got:\n{combined}"
    );
    assert!(
        combined.contains("FAIL"),
        "refusal lines must print, got:\n{combined}"
    );
    assert!(
        !combined.contains("Traceback"),
        "typed refusal, not a traceback, got:\n{combined}"
    );
    let log = std::fs::read_to_string(&stub.log).expect("cargo must be invoked");
    assert!(
        log.contains("invoked"),
        "cargo must be invoked even for a fresh binary"
    );
}

#[test]
fn empty_p11_call_extract_refuses_without_building() {
    let (script, _root) = script_and_root();
    let fake = FakeRoot::create("empty");
    let stub = StubCargo::create("empty");
    let out = Command::new("timeout")
        .arg("900")
        .arg("python3")
        .arg("-I")
        .arg(&script)
        .arg("--emit-records")
        .arg(&fake.root)
        .env("PATH", stub.path_with_stub())
        .env("P11_CALL_EXTRACT", "")
        .output()
        .expect("run check-callers.py");
    let combined = combined_of(&out);
    assert_eq!(
        out.status.code(),
        Some(1),
        "empty P11_CALL_EXTRACT must refuse with exit 1, got:\n{combined}"
    );
    assert!(
        combined.contains("is not an executable file"),
        "typed preflight refusal must print, got:\n{combined}"
    );
    assert!(
        combined.contains("call-extract refused"),
        "refusal must carry the typed prefix, got:\n{combined}"
    );
    assert!(
        combined.contains("FAIL"),
        "refusal lines must print, got:\n{combined}"
    );
    assert!(
        combined.contains("P11_CALL_EXTRACT=''"),
        "refusal must name the empty path, got:\n{combined}"
    );
    assert!(
        !combined.contains("Traceback"),
        "typed refusal, not a traceback, got:\n{combined}"
    );
    assert!(
        !stub.log.exists(),
        "an explicitly empty prebuilt path must not trigger a nested build"
    );
}

/// A prebuilt extractor stand-in: echoes every input file back with
/// empty docs except for the expected calls for each DEVTOOLS_READS key,
/// including the split-tool test-inventory source read,
/// each at a line inside the real enclosing fn the fake root provides.
/// `form_override` replaces every record's form (the malformed-form
/// test passes `"call"` so every record refuses).
struct StubExtractor {
    path: PathBuf,
}

impl StubExtractor {
    fn create(tag: &str) -> Self {
        Self::build(tag, None)
    }

    fn create_with_form(tag: &str, form: &str) -> Self {
        Self::build(tag, Some(form))
    }

    fn build(tag: &str, form_override: Option<&str>) -> Self {
        let dir =
            std::env::temp_dir().join(format!("p11-stubextract-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("stub dir");
        let path = dir.join("call-extract");
        // (path suffix, line, enclosing, form, segments or None for method).
        // Lines sit inside the fake fns FakeRoot writes (9 lines each).
        let calls: &[(&str, u32, &str, &str, &[&str])] = &[
            (
                "call-extract/src/extract.rs",
                4,
                "extract_file",
                "path",
                &["std", "fs", "read"],
            ),
            (
                "cutscan/src/lib.rs",
                4,
                "depcheck",
                "path",
                &["std", "fs", "read_to_string"],
            ),
            (
                "cutscan/src/lib.rs",
                13,
                "parse",
                "path",
                &["std", "fs", "read_to_string"],
            ),
            (
                "cutscan/src/main.rs",
                4,
                "main",
                "path",
                &["std", "fs", "read_to_string"],
            ),
            (
                "cutscan/src/main.rs",
                13,
                "read_allowlist",
                "path",
                &["std", "fs", "read_to_string"],
            ),
            (
                "cutscan/src/mods.rs",
                4,
                "canon_path",
                "path",
                &["std", "fs", "canonicalize"],
            ),
            (
                "cutscan/src/mods.rs",
                13,
                "check_scanner_census",
                "path",
                &["std", "fs", "read_to_string"],
            ),
            (
                "cutscan/src/mods.rs",
                22,
                "closure_files_lenient",
                "method",
                &["is_file"],
            ),
            (
                "cutscan/src/mods.rs",
                31,
                "collect_lenient",
                "method",
                &["is_file"],
            ),
            (
                "cutscan/src/mods.rs",
                32,
                "collect_lenient",
                "method",
                &["is_file"],
            ),
            (
                "cutscan/src/mods.rs",
                33,
                "collect_lenient",
                "method",
                &["is_file"],
            ),
            (
                "cutscan/src/mods.rs",
                34,
                "collect_lenient",
                "path",
                &["std", "fs", "read_to_string"],
            ),
            (
                "cutscan/src/mods.rs",
                40,
                "display_path",
                "path",
                &["std", "fs", "canonicalize"],
            ),
            (
                "movecheck/src/fmtnorm.rs",
                4,
                "resolve_from",
                "method",
                &["is_file"],
            ),
            (
                "movecheck/src/fmtnorm.rs",
                5,
                "resolve_from",
                "method",
                &["is_file"],
            ),
            (
                "movecheck/src/lib.rs",
                4,
                "read_source",
                "path",
                &["std", "fs", "read_to_string"],
            ),
            (
                "split-tool/src/dispatch.rs",
                4,
                "run",
                "path",
                &["std", "fs", "read_to_string"],
            ),
            (
                "split-tool/src/dispatch.rs",
                13,
                "split_child_items",
                "path",
                &["std", "fs", "read_to_string"],
            ),
            (
                "regroup/src/cargo.rs",
                4,
                "resolve_span_file",
                "path",
                &["std", "fs", "canonicalize"],
            ),
            (
                "regroup/src/cargo.rs",
                5,
                "resolve_span_file",
                "path",
                &["std", "fs", "canonicalize"],
            ),
            (
                "regroup/src/files.rs",
                4,
                "rust_files",
                "method",
                &["is_dir"],
            ),
            (
                "regroup/src/files.rs",
                5,
                "rust_files",
                "method",
                &["is_file"],
            ),
            (
                "regroup/src/files.rs",
                6,
                "rust_files",
                "path",
                &["std", "fs", "read_dir"],
            ),
            (
                "regroup/src/lib.rs",
                4,
                "read_text",
                "path",
                &["std", "fs", "read_to_string"],
            ),
            (
                "regroup/src/plan.rs",
                4,
                "plan_with",
                "method",
                &["is_file"],
            ),
            (
                "regroup/src/verify.rs",
                4,
                "check_non_rust",
                "path",
                &["std", "fs", "read"],
            ),
            (
                "regroup/src/verify.rs",
                5,
                "check_non_rust",
                "path",
                &["std", "fs", "read"],
            ),
            (
                "regroup/src/verify.rs",
                13,
                "verify_files",
                "method",
                &["is_dir"],
            ),
            (
                "regroup/src/verify.rs",
                14,
                "verify_files",
                "method",
                &["is_file"],
            ),
            (
                "regroup/src/verify.rs",
                15,
                "verify_files",
                "path",
                &["std", "fs", "read_dir"],
            ),
        ];
        let mut table = String::from("CALLS = [\n");
        for (suffix, line, enclosing, form, segs) in calls {
            let segs = segs
                .iter()
                .map(|s| format!("'{s}'"))
                .collect::<Vec<_>>()
                .join(", ");
            table.push_str(&format!(
                "    ('{suffix}', {line}, '{enclosing}', '{form}', [{segs}]),\n"
            ));
        }
        table.push_str("]\n");
        let mut script: String = concat!(
            "#!/usr/bin/env python3\n",
            "import json, sys\n",
            "__TABLE__",
            "files = []\n",
            "for p in sys.argv[5:]:\n",
            "    calls = []\n",
            "    for (suffix, line, enc, form, segs) in CALLS:\n",
            "        if not p.endswith(suffix):\n",
            "            continue\n",
            "        if form == 'path':\n",
            "            calls.append({'line': line, 'col': 1, 'enclosing': enc,\n",
            "                          'form': '__FORM_PATH__', 'segments': segs,\n",
            "                          'resolved': segs,\n",
            "                          'resolution': 'resolved', 'receiver_text': None,\n",
            "                          'receiver_idents': [], 'receiver_simple': None,\n",
            "                          'test_context': False,\n",
            "                          'args': [{'text': 'argv_path',\n",
            "                                    'idents': ['argv_path'],\n",
            "                                    'is_bare_str': False}]})\n",
            "        else:\n",
            "            calls.append({'line': line, 'col': 1, 'enclosing': enc,\n",
            "                          'form': '__FORM_METHOD__', 'segments': segs,\n",
            "                          'resolved': None,\n",
            "                          'resolution': 'method',\n",
            "                          'receiver_text': 'argv_path',\n",
            "                          'receiver_idents': ['argv_path'],\n",
            "                          'receiver_simple': 'argv_path',\n",
            "                          'test_context': False, 'args': []})\n",
            "    files.append({'path': p, 'defs': [], 'fns': [],\n",
            "                  'calls': calls, 'macros': [], 'error': None})\n",
            "print(json.dumps({'schema': 1, 'files': files}))\n",
        )
        .replace("__TABLE__", &table);
        match form_override {
            None => {
                script = script
                    .replace("__FORM_PATH__", "path")
                    .replace("__FORM_METHOD__", "method");
            }
            Some(form) => {
                script = script
                    .replace("__FORM_PATH__", form)
                    .replace("__FORM_METHOD__", form);
            }
        }
        std::fs::write(&path, script).expect("write stub");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perm = std::fs::metadata(&path).expect("stub stat").permissions();
            perm.set_mode(0o755);
            std::fs::set_permissions(&path, perm).expect("chmod stub");
        }
        Self { path }
    }
}

impl Drop for StubExtractor {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.path.parent().expect("stub dir"));
    }
}

#[test]
fn valid_p11_call_extract_is_accepted_without_building() {
    let (script, _root) = script_and_root();
    let fake = FakeRoot::create("valid");
    let tool_src = fake.root.join("crates/devtools/call-extract/src");
    std::fs::write(
        tool_src.join("extract.rs"),
        "fn extract_file() {\n    let a = 1;\n    let b = 2;\n    let c = 3;\n}\n",
    )
    .expect("fake extract.rs");
    let stub = StubCargo::create("valid");
    let extractor = StubExtractor::create("valid");
    let out = Command::new("timeout")
        .arg("900")
        .arg("python3")
        .arg("-I")
        .arg(&script)
        .arg("--emit-records")
        .arg(&fake.root)
        .env("PATH", stub.path_with_stub())
        .env("P11_CALL_EXTRACT", &extractor.path)
        .output()
        .expect("run check-callers.py");
    let combined = combined_of(&out);
    assert_eq!(
        out.status.code(),
        Some(0),
        "a valid prebuilt extractor must be accepted, got:\n{combined}"
    );
    assert!(
        combined.contains("# 0 records"),
        "empty extraction must report zero records, got:\n{combined}"
    );
    assert!(
        !combined.contains("FAIL"),
        "acceptance must print no refusal, got:\n{combined}"
    );
    assert!(
        !combined.contains("Traceback"),
        "acceptance, not a traceback, got:\n{combined}"
    );
    assert!(
        !stub.log.exists(),
        "a valid prebuilt path must not trigger a nested build"
    );
}

#[test]
fn malformed_call_form_refuses() {
    let (script, _root) = script_and_root();
    let fake = FakeRoot::create("badform");
    let tool_src = fake.root.join("crates/devtools/call-extract/src");
    std::fs::write(
        tool_src.join("extract.rs"),
        "fn extract_file() {\n    let a = 1;\n    let b = 2;\n    let c = 3;\n}\n",
    )
    .expect("fake extract.rs");
    let stub = StubCargo::create("badform");
    let extractor = StubExtractor::create_with_form("badform", "call");
    let out = Command::new("timeout")
        .arg("900")
        .arg("python3")
        .arg("-I")
        .arg(&script)
        .arg("--emit-records")
        .arg(&fake.root)
        .env("PATH", stub.path_with_stub())
        .env("P11_CALL_EXTRACT", &extractor.path)
        .output()
        .expect("run check-callers.py");
    let combined = combined_of(&out);
    assert_eq!(
        out.status.code(),
        Some(1),
        "an unknown call form must refuse with exit 1, got:\n{combined}"
    );
    assert!(
        combined.contains("call-extract malformed call form"),
        "typed form refusal must print, got:\n{combined}"
    );
    assert!(
        combined.contains("FAIL"),
        "refusal lines must print, got:\n{combined}"
    );
    assert!(
        !combined.contains("Traceback"),
        "typed refusal, not a traceback, got:\n{combined}"
    );
    assert!(
        !stub.log.exists(),
        "a malformed prebuilt output must not trigger a nested build"
    );
}
