//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! CLI shape: usage errors, JSON envelope, per-file typed errors.

use std::process::Command;

fn binary() -> std::path::PathBuf {
    let mut path = std::env::current_exe().expect("test exe");
    path.pop();
    if path.file_name().is_some_and(|name| name == "deps") {
        path.pop();
    }
    path.join("call-extract")
}

#[test]
fn usage_errors_exit_2() {
    for args in [vec![], vec!["--calls", "read"], vec!["only-a-file.rs"]] {
        let output = Command::new(binary()).args(&args).output().expect("run");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn json_envelope_and_file_error() {
    let dir = std::env::temp_dir().join(format!("call-extract-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ok = dir.join("ok.rs");
    std::fs::write(&ok, "fn g(p: &str) { std::fs::read(p); }\n").unwrap();
    let bad = dir.join("bad.rs");
    std::fs::write(&bad, "fn broken( {\n").unwrap();
    let missing = dir.join("missing.rs");
    let output = Command::new(binary())
        .args([
            "--calls",
            "read",
            "--methods",
            "open",
            &ok.to_string_lossy(),
            &bad.to_string_lossy(),
            &missing.to_string_lossy(),
        ])
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(0));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["schema"], 1);
    assert_eq!(json["files"].as_array().unwrap().len(), 3);
    assert!(json["files"][0]["error"].is_null());
    assert_eq!(json["files"][1]["error"]["code"], "parse-error");
    assert_eq!(json["files"][2]["error"]["code"], "read-error");
    assert_eq!(json["files"][0]["calls"].as_array().unwrap().len(), 1);
    std::fs::remove_dir_all(&dir).unwrap();
}
