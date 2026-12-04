//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Shared integration-test support: fixture trees under the process
//! temporary directory and a fake `cargo check` that replays canned
//! JSON diagnostics (one script and response dir per test name, so
//! parallel tests never share a path).

#![allow(dead_code)]

use std::path::{Path, PathBuf};

/// Process-shared test root (respects `TMPDIR`).
pub fn test_root() -> PathBuf {
    std::env::temp_dir().join(format!("regroup-it-{}", std::process::id()))
}

/// Write a fixture tree: `files` are (relative path, content).
pub fn fixture_tree(name: &str, files: &[(&str, &str)]) -> PathBuf {
    let root = test_root().join("trees").join(name);
    if root.exists() {
        std::fs::remove_dir_all(&root).expect("clean tree");
    }
    for (rel, content) in files {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&path, content).expect("write");
    }
    root
}

/// Copy a directory tree (files only, no symlinks).
pub fn copy_tree(src: &Path, dst: &Path) {
    if dst.exists() {
        std::fs::remove_dir_all(dst).expect("clean dst");
    }
    let mut stack = vec![src.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("readdir") {
            let entry = entry.expect("entry");
            let path = entry.path();
            let rel = path.strip_prefix(src).expect("prefix");
            if entry.file_type().expect("ft").is_dir() {
                stack.push(path);
            } else {
                let target = dst.join(rel);
                std::fs::create_dir_all(target.parent().expect("parent")).expect("mkdir");
                std::fs::copy(&path, &target).expect("copy");
            }
        }
    }
}

/// Install canned `cargo check` responses under `name` and return
/// the cargo prefix invoking the fake. Responses replay in call order
/// (`call-1.json`, ...); each is raw stdout text.
pub fn fake_cargo(name: &str, responses: &[String]) -> Vec<String> {
    let root = test_root().join("fake");
    std::fs::create_dir_all(&root).expect("mkdir fake");
    // One script per test name: parallel tests never share a path,
    // so no write can tear under a reader.
    let script = root.join(format!("fake-cargo-{name}.sh"));
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\n\
             dir=\"{root}/{name}\"\n\
             counter=\"$dir/counter\"\n\
             n=1\n\
             if [ -f \"$counter\" ]; then n=$(($(cat \"$counter\") + 1)); fi\n\
             echo \"$n\" > \"$counter\"\n\
             cat \"$dir/call-$n.json\"\n",
            root = root.display()
        ),
    )
    .expect("write fake");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    let dir = root.join(name);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).expect("clean responses");
    }
    std::fs::create_dir_all(&dir).expect("mkdir responses");
    for (index, body) in responses.iter().enumerate() {
        std::fs::write(dir.join(format!("call-{}.json", index + 1)), body).expect("write resp");
    }
    // Routed by tree basename baked into the script: no environment
    // mutation, so parallel tests stay isolated.
    vec![script.display().to_string()]
}

/// Fake cargo that fails without diagnostics: prints `stderr` to
/// stderr, prints nothing to stdout, and exits `code`. Killing
/// infrastructure-failure tests: an empty stream on failure is a
/// refusal, never clean.
pub fn fake_cargo_failing(name: &str, stderr: &str, code: i32) -> Vec<String> {
    let root = test_root().join("fake");
    std::fs::create_dir_all(&root).expect("mkdir fake");
    let script = root.join(format!("fake-cargo-{name}.sh"));
    let err_file = root.join(format!("fake-cargo-{name}.stderr"));
    std::fs::write(&err_file, stderr).expect("write stderr");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\ncat \"{}\" >&2\nexit {code}\n",
            err_file.display(),
        ),
    )
    .expect("write fake");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    vec![script.display().to_string()]
}

/// One `compiler-message` JSON line.
pub fn compiler_message(
    code: Option<&str>,
    level: &str,
    message: &str,
    spans: Vec<serde_json::Value>,
) -> String {
    let mut record = serde_json::Map::new();
    record.insert(
        "reason".to_string(),
        serde_json::Value::String("compiler-message".to_string()),
    );
    let mut msg = serde_json::Map::new();
    match code {
        Some(code) => {
            let mut code_obj = serde_json::Map::new();
            code_obj.insert(
                "code".to_string(),
                serde_json::Value::String(code.to_string()),
            );
            msg.insert("code".to_string(), serde_json::Value::Object(code_obj));
        }
        None => {
            msg.insert("code".to_string(), serde_json::Value::Null);
        }
    }
    msg.insert(
        "level".to_string(),
        serde_json::Value::String(level.to_string()),
    );
    msg.insert(
        "message".to_string(),
        serde_json::Value::String(message.to_string()),
    );
    msg.insert("spans".to_string(), serde_json::Value::Array(spans));
    record.insert("message".to_string(), serde_json::Value::Object(msg));
    serde_json::Value::Object(record).to_string()
}

/// One primary span JSON object.
pub fn primary_span(
    file: &str,
    byte_start: usize,
    byte_end: usize,
    line: usize,
    column: usize,
) -> serde_json::Value {
    serde_json::json!({
        "file_name": file,
        "byte_start": byte_start,
        "byte_end": byte_end,
        "line_start": line,
        "column_start": column,
        "is_primary": true,
        "expansion": null,
    })
}

/// Locate the `nth` (0-based) occurrence of `needle` in `text` as
/// (byte_start, byte_end, line_1based, col_1based).
pub fn locate(text: &str, needle: &str, nth: usize) -> (usize, usize, usize, usize) {
    let mut from = 0;
    let mut at = 0;
    for _ in 0..=nth {
        at = text[from..].find(needle).expect("needle") + from;
        from = at + 1;
    }
    let line = text[..at].matches('\n').count() + 1;
    let col = text[..at].rfind('\n').map_or(at, |pos| at - pos - 1) + 1;
    (at, at + needle.len(), line, col)
}

/// A default single-config set for loop tests.
pub fn one_config() -> p11scope_regroup::configs::Configs {
    p11scope_regroup::configs::default_configs()
}

/// Minimal spec text over `src/engine.rs` with one component.
pub fn spec_text(field: &str, strukt: &str, owner: &str, fields: &[&str]) -> String {
    spec_text_diag(field, strukt, owner, fields, None)
}

/// [`spec_text`] with an explicit `diag_path` for qualified
/// diagnostic spellings.
pub fn spec_text_diag(
    field: &str,
    strukt: &str,
    owner: &str,
    fields: &[&str],
    diag_path: Option<&str>,
) -> String {
    let diag = diag_path
        .map(|path| format!("\ndiag_path = \"{path}\""))
        .unwrap_or_default();
    format!(
        "schema_version = 1\n\n[struct]\nname = \"Engine\"\nfile = \"src/engine.rs\"\nconstructor = \"empty\"{diag}\n\n[[component]]\nfield = \"{field}\"\nstruct_name = \"{strukt}\"\nowner_file = \"{owner}\"\nfields = [{}]\n",
        fields
            .iter()
            .map(|name| format!("\"{name}\""))
            .collect::<Vec<_>>()
            .join(", ")
    )
}
