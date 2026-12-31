//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/cli.rs
//!
//! `--module-only` argument rules: accepted on profile/trace/run,
//! refused beside the exclusive selectors, and refused on
//! inventory, inspect and doctor with a named message.

use super::*;
use std::ffi::OsString;

fn argv(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}

fn usage_message(words: &[&str]) -> String {
    match parse(argv(words)) {
        Err(CliError::Usage { message, .. }) => message,
        Err(other) => panic!("expected a usage error, got {other:?}"),
        Ok(command) => panic!("expected a usage error, parsed {command:?}"),
    }
}

#[test]
fn module_only_parses_on_profile_repeatable() {
    let Command::Profile(a) = parse(argv(&[
        "profile",
        "--system",
        "--module-only",
        "/opt/a.so",
        "--module-only",
        "/opt/b.so",
    ]))
    .unwrap() else {
        panic!("profile must parse");
    };
    assert_eq!(
        a.module_only,
        vec![PathBuf::from("/opt/a.so"), PathBuf::from("/opt/b.so")]
    );
    assert!(a.prearm_modules.is_empty());
    assert!(a.modules.is_empty());
    assert!(a.manifests.is_empty());
}

#[test]
fn module_only_parses_on_trace() {
    let Command::Trace(t) = parse(argv(&[
        "trace",
        "--pid",
        "42",
        "--module-only",
        "/opt/p.so",
    ]))
    .unwrap() else {
        panic!("trace must parse");
    };
    assert_eq!(t.module_only, vec![PathBuf::from("/opt/p.so")]);
}

#[test]
fn module_only_allows_scope_and_evidence_flags() {
    let Command::Profile(a) = parse(argv(&[
        "profile",
        "--cgroup",
        "/sys/fs/cgroup/x",
        "--module-only",
        "/opt/p.so",
        "--exclude-module",
        "other.so",
    ]))
    .unwrap() else {
        panic!("profile must parse");
    };
    assert_eq!(a.module_only, vec![PathBuf::from("/opt/p.so")]);
    assert_eq!(a.exclude_modules, vec![PathBuf::from("other.so")]);
}

#[test]
fn module_only_refuses_beside_module_both_orders() {
    for words in [
        vec![
            "profile",
            "--system",
            "--module-only",
            "/opt/p.so",
            "--module",
            "/opt/q.so",
        ],
        vec![
            "profile",
            "--system",
            "--module",
            "/opt/q.so",
            "--module-only",
            "/opt/p.so",
        ],
    ] {
        let message = usage_message(&words);
        assert_eq!(
            message,
            "--module-only cannot be combined with --module (module-only lists the exact provider files to observe; --module only narrows a scan)"
        );
    }
}

#[test]
fn module_only_refuses_beside_prearm_module() {
    let message = usage_message(&[
        "profile",
        "--system",
        "--module-only",
        "/opt/p.so",
        "--prearm-module",
        "/opt/q.so",
    ]);
    assert_eq!(
        message,
        "--module-only cannot be combined with --prearm-module (module-only already pins its listed files before any mapping)"
    );
}

#[test]
fn module_only_refuses_beside_manifest() {
    let message = usage_message(&[
        "trace",
        "--pid",
        "42",
        "--module-only",
        "/opt/p.so",
        "--manifest",
        "/opt/m.json",
    ]);
    assert_eq!(
        message,
        "--module-only cannot be combined with --manifest (a manifest names its own provider files)"
    );
}

#[test]
fn module_only_refuses_beside_max_scan_pids() {
    let message = usage_message(&[
        "profile",
        "--system",
        "--module-only",
        "/opt/p.so",
        "--max-scan-pids",
        "10",
    ]);
    assert_eq!(
        message,
        "--module-only cannot be combined with --max-scan-pids (module-only runs no process scan to bound)"
    );
}

#[test]
fn module_only_refuses_beside_track_short_lived() {
    let message = usage_message(&[
        "profile",
        "--system",
        "--track-short-lived",
        "--module-only",
        "/opt/p.so",
    ]);
    assert_eq!(
        message,
        "--module-only cannot be combined with --track-short-lived (exit classification without scans is not supported)"
    );
}

#[test]
fn module_only_parses_on_run() {
    let Command::Run(a) =
        parse(argv(&["run", "--module-only", "/opt/p.so", "--", "true"])).unwrap()
    else {
        panic!("run must parse");
    };
    assert_eq!(a.module_only, vec![PathBuf::from("/opt/p.so")]);
    assert!(a.prearm_modules.is_empty());
}

#[test]
fn module_only_refuses_beside_module_on_run() {
    let message = usage_message(&[
        "run",
        "--module",
        "/opt/q.so",
        "--module-only",
        "/opt/p.so",
        "--",
        "true",
    ]);
    assert_eq!(
        message,
        "--module-only cannot be combined with --module (module-only lists the exact provider files to observe; --module only narrows a scan)"
    );
}

#[test]
fn module_only_refused_on_inventory() {
    let message = usage_message(&["inventory", "--system", "--module-only", "/opt/p.so"]);
    assert_eq!(
        message,
        "--module-only is not supported on inventory (it is a profile/trace/run option)"
    );
}

#[test]
fn module_only_refused_on_inspect() {
    let message = usage_message(&["inspect", "--pid", "42", "--module-only", "/opt/p.so"]);
    assert_eq!(
        message,
        "--module-only is not supported on inspect (inspect is a scanner; it is a profile/trace/run option)"
    );
}

#[test]
fn module_only_refused_on_doctor() {
    let message = usage_message(&["doctor", "--module-only", "/opt/p.so"]);
    assert_eq!(
        message,
        "--module-only is a profile/trace/run option; doctor takes no capture options"
    );
}

#[test]
fn module_only_requires_a_non_empty_value() {
    let message = usage_message(&["profile", "--system", "--module-only", ""]);
    assert_eq!(message, "--module-only requires a non-empty value");
}

#[test]
fn validate_module_only_excludes_refuses_conflicts() {
    let real = PathBuf::from("/opt/p.so");
    let message =
        validate_module_only_excludes(std::slice::from_ref(&real), std::slice::from_ref(&real))
            .unwrap_err();
    assert!(message.contains("--module-only"), "{message}");
    assert!(message.contains("both included and excluded"), "{message}");
    let message =
        validate_module_only_excludes(std::slice::from_ref(&real), &[PathBuf::from("p.so")])
            .unwrap_err();
    assert!(message.contains("--module-only"), "{message}");
    assert!(message.contains("(file name)"), "{message}");
    assert!(validate_module_only_excludes(&[], std::slice::from_ref(&real)).is_ok());
    assert!(validate_module_only_excludes(&[real], &[PathBuf::from("other.so")]).is_ok());
}

/// A `--module` path is read before the first call only when it is
/// absolute, so a relative one is made absolute as it is read; a bare
/// name stays a name to match.
#[test]
fn a_relative_module_path_becomes_absolute() {
    let Command::Profile(a) = parse(argv(&[
        "profile",
        "--system",
        "--module",
        "./lib.so",
        "--module",
        "sub/../lib.so",
        "--module",
        "libname.so",
    ]))
    .unwrap() else {
        panic!("profile must parse");
    };
    let here = std::env::current_dir().unwrap();
    assert_eq!(
        a.modules,
        vec![
            here.join("lib.so"),
            here.join("sub/../lib.so"),
            PathBuf::from("libname.so")
        ]
    );
}
