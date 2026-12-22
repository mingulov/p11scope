
// Every generated `include!` part of `paths`, and the license its
// including file is under. A part holds moved text and no header.
fn license_include_parts(
    root: &std::path::Path,
    paths: &[String],
) -> std::collections::BTreeMap<String, &'static str> {
    let mut parts = std::collections::BTreeMap::new();
    for path in paths.iter().filter(|path| path.ends_with(".rs")) {
        let license = license_expected_header(path)
            .and_then(|header| header.rsplit(' ').next())
            .expect("a Rust file has an expected license");
        if root.join(path).is_file() {
            for part in split_sources::parts_of(root, path) {
                parts.insert(part, license);
            }
        }
    }
    parts
}

// Applies `license_header_error` to every `path` under `root`, skipping
// symlinks (pinned separately on the tree; fixtures have none). A
// generated part needs no header, but REUSE.toml must give it its
// including file's license, and no other.
fn license_check_files(root: &std::path::Path, paths: &[String]) -> Vec<String> {
    let mut violations = Vec::new();
    let parts = license_include_parts(root, paths);
    let annotations =
        license_reuse_annotations(&fs::read_to_string(root.join("REUSE.toml")).unwrap_or_default());
    for path in paths {
        if let Some(license) = parts.get(path) {
            let found: Vec<&str> = annotations
                .iter()
                .filter(|annotation| {
                    annotation
                        .paths
                        .iter()
                        .any(|pattern| license_reuse_pattern_matches(pattern, path))
                })
                .map(|annotation| annotation.license.as_str())
                .collect();
            if found != [*license] {
                violations.push(format!(
                    "{path}: REUSE.toml must annotate this part {license} once, found {found:?}"
                ));
            }
            continue;
        }
        let full = root.join(path);
        if full
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_symlink())
        {
            continue;
        }
        match fs::read(&full) {
            Ok(content) => {
                if let Some(reason) = license_header_error(path, &content) {
                    violations.push(format!("{path}: {reason}"));
                }
            }
            Err(error) => violations.push(format!("{path}: unreadable: {error}")),
        }
    }
    violations
}

fn license_tracked_files() -> Vec<String> {
    let output = Command::new("git")
        .args(["ls-files", "-z"])
        .output()
        .expect("git ls-files must run from the package root");
    assert!(
        output.status.success(),
        "git ls-files failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
        .stdout
        .split(|byte| *byte == 0)
        .filter(|chunk| !chunk.is_empty())
        .map(|chunk| String::from_utf8(chunk.to_vec()).expect("tracked paths must be UTF-8"))
        .collect()
}

/// Exact reviewed upstream filenames and license expressions in dependency
/// tooling, original-source provenance and its negative/positive fixtures.
/// Each exception binds both path and trimmed line hash; project license
/// declarations and arbitrary comments retain the strict relicense gate.
const LICENSE_PROVENANCE_LINES: &[(&str, &str)] = &[
    (
        "third-party/licenses/sources.json",
        "6643927c9df1bef7e37248a21efacb2bbea9ec476bf566385d266400da6b7f4a",
    ),
    (
        "third-party/licenses/sources.json",
        "f0615a70ccddb8eab2eeb03ca434e01860cc7f00a58e5a990853bf7dfd09603d",
    ),
    (
        "third-party/licenses/sources.json",
        "5549f664c0083f32a4562eb23b4425c58390a8047f9df8f055fc5fc29d8a56c1",
    ),
    (
        "third-party/licenses/sources.json",
        "52ed463f126cececb0381a634a866fa91b60d8ad1dd55c6b88dfce9eeddc76fc",
    ),
    (
        "third-party/licenses/sources.json",
        "47f8029f7632cf7b5b1c9fa862943d39dfbe586dffc0eb26012543e7be2f8b4c",
    ),
    (
        "third-party/licenses/sources.json",
        "ed3a09c0c05d47e3ff039cbc2ae8d2f2d3dff3b45d2c72ce8ccced335f560d02",
    ),
    (
        "third-party/licenses/sources.json",
        "b11f723fdf76510492fbebaee9a7fd68b73b78472419698a6e713588a8f9f216",
    ),
    (
        "third-party/licenses/sources.json",
        "a76bbf46011b98c8c786a13211f279a32db63981c059c9b6b4749ba0dd61e743",
    ),
    (
        "scripts/release-notices.py",
        "2b4a85765e6184bdeb7f929bbeb5ef226fbf499bf8f3f78fc1684ba19f1a30b7",
    ),
    (
        "tests/python/test_release_notices.py",
        "dde9af2701f62bfb0add0ffd1719b6ad4885eb2e3da69807ed38442fa687421f",
    ),
    (
        "tests/python/test_release_notices.py",
        "c2c299cf5a89c77220c4c06f1637a5fd709998add0052c75e35e48dff9cf9cb6",
    ),
    (
        "tests/python/test_release_notices.py",
        "f47e5297de8214f62352c3cba799f273ae1e9715abf088b868c865f1f2eb52f8",
    ),
    (
        "scripts/offline-dependencies.py",
        "f30fee0bf6b494d477f15672bcade1c817f83d7c203b91bc2a86b4ed0ce87476",
    ),
    (
        "scripts/offline-dependencies.py",
        "99bcb536a9d5ab98abe5d059b3635ffd4a779e7bff77c26657b48b2d9689c20c",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "e799b98f78039b23f8de996d2825bacca796071a6029596c71b4c4f061d62145",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "f8631cec6e9ee694665faea2c9a79039d1f01efafc1408bc79c47189485414bb",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "26582f2c5e3fc9e667744ab6f5de8fad086e46fefde91e7d507dbd2b6d6ec168",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "b34c40bdbcc7b946b272be45cad182655c271e6c3dbed080242c35bd941123d2",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "8fb78cd63cd752215f0a5edf3a3a8cb46b09432301e17183aae22e254eb9bbaf",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "d09efcaccf9bb61e9725c22a99e31f562c87e66cce4d3b7683a1c197a82cf705",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "d816903bcd5f58add26676417614c064ba09f82ab44efc993b53fbf25a802ba2",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "d1e8c556908966d787400bdedf8de0e974b742be0b0fc0f65f2af07fca73801c",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "ef028fd1fb095b6d9380d0d409a952228886e4cf29d40bf7b852c4cb7d917912",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "14d7dc1947ccf1250c6bc5d11f0df09ed3a1ee43f59444bc76e2a4364048dedd",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "d31bca7c7d65526fa98f95bedbaf371a1b0e1fe49611c1730ba218dada2f76eb",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "c5dfe15f3b79d887884126f2a1a6366a46c5b017793fb50643bbfecf9e0c3c1f",
    ),
    // Tiny upstream source fixture and its exact tree assertion.
    (
        "tests/python/test_offline_dependencies.py",
        "dadb209b8189d054bf657e24679e167387a8fa09a4eaf7af8193f6550441838b",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "fc94905bd22b51afdc6bada2b30be615c0e8032756d1be4e6bc223054ad0fab7",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "0e5ac5e5afc9473dd51c98b4ac462fb239470e7402e8fbef03c0a47e95a8821d",
    ),
];

fn license_line_digest(line: &str) -> String {
    use sha2::{Digest as _, Sha256};
    Sha256::digest(line.trim().as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn is_upstream_provenance_filename(path: &str, text: &str, offset: usize, marker: &str) -> bool {
    let original_filenames = matches!(
        path,
        "scripts/offline-dependencies.py" | "tests/python/test_offline_dependencies.py"
    ) && (marker == LICENSE_LEGACY_MARKERS[0]
        || marker == LICENSE_LEGACY_MARKERS[1]);
    let release_provenance = matches!(
        path,
        "third-party/licenses/sources.json"
            | "scripts/release-notices.py"
            | "tests/python/test_release_notices.py"
    );
    if !original_filenames && !release_provenance {
        return false;
    }
    let line_start = text[..offset].rfind('\n').map_or(0, |index| index + 1);
    let line_end = text[offset..]
        .find('\n')
        .map_or(text.len(), |index| offset + index);
    let digest = license_line_digest(&text[line_start..line_end]);
    LICENSE_PROVENANCE_LINES
        .iter()
        .any(|(allowed_path, allowed)| *allowed_path == path && *allowed == digest)
}

fn license_legal_surface_errors(root: &std::path::Path, tracked: &[String]) -> Vec<String> {
    let mut errors = Vec::new();
    let is_tree = root.as_os_str() == ".";
    for (name, marker) in [
        ("LICENSE", "Version 3, 29 June 2007"),
        ("LICENSES/GPL-2.0-only.txt", "Version 2, June 1991"),
        ("LICENSES/GPL-2.0-or-later.txt", "Version 2, June 1991"),
    ] {
        match fs::read_to_string(root.join(name)) {
            Ok(text) if text.contains(marker) => {}
            Ok(_) => errors.push(format!("{name} lacks its canonical version marker")),
            Err(error) => errors.push(format!("{name} unreadable: {error}")),
        }
        if is_tree && !tracked.iter().any(|path| path == name) {
            errors.push(format!("{name} is not tracked"));
        }
    }
    for removed in LICENSE_REMOVED_TEXTS {
        if tracked.iter().any(|path| path == removed) {
            errors.push(format!("{removed} is still tracked"));
        }
        if root.join(removed).exists() {
            errors.push(format!("{removed} still exists on disk"));
        }
    }
    for (manifest, expected) in LICENSE_MANIFESTS {
        match fs::read_to_string(root.join(manifest)) {
            Ok(text) => {
                let licenses: Vec<&str> = text
                    .lines()
                    .filter_map(|line| {
                        let (key, value) = line.split_once('=')?;
                        (key.trim() == "license").then_some(value.trim())
                    })
                    .collect();
                let want = format!("\"{expected}\"");
                if licenses.as_slice() != [want.as_str()] {
                    errors.push(format!(
                        "{manifest} must declare exactly `license = \"{expected}\"`"
                    ));
                }
            }
            Err(error) => errors.push(format!("{manifest} unreadable: {error}")),
        }
    }
    for path in tracked {
        let full = root.join(path);
        if full
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_symlink())
        {
            continue;
        }
        match fs::read(&full) {
            Ok(content) => {
                let text = String::from_utf8_lossy(&content);
                if LICENSE_LEGACY_MARKERS.iter().any(|marker| {
                    text.match_indices(marker).any(|(offset, _)| {
                        !is_upstream_provenance_filename(path, &text, offset, marker)
                    })
                }) {
                    errors.push(format!("{path} names a pre-relicense text"));
                }
            }
            Err(error) => errors.push(format!("{path} unreadable: {error}")),
        }
    }
    errors
}

#[test]
fn license_headers_cover_every_tracked_source_file() {
    let tracked = license_tracked_files();
    let violations = license_check_files(std::path::Path::new("."), &tracked);
    assert!(
        violations.is_empty(),
        "files missing their exact SPDX header:\n{}",
        violations.join("\n")
    );

    // No in-scope source file may evade its header through a symlink.
    let symlinks: Vec<&str> = tracked
        .iter()
        .filter(|path| {
            [".rs", ".py", ".sh", ".md", ".c", ".h"]
                .iter()
                .any(|ext| path.ends_with(ext))
                && std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
        })
        .map(String::as_str)
        .collect();
    assert!(
        symlinks.is_empty(),
        "in-scope source symlinks: {symlinks:?}"
    );

    // Every exempt `include!`d Rust file is still tracked (a stale
    // entry fails), still `//`-headed (a real module file moves back
    // in scope), and still really included from its named site (a
    // moved include drops the exemption).
    for (file, site, snippet) in LICENSE_RUST_INCLUDE_FILES {
        assert!(
            tracked.iter().any(|path| path == file),
            "exempt include file {file} is no longer tracked; drop its exemption"
        );
        let first = read(file).lines().next().unwrap_or("").to_string();
        assert_eq!(
            first, "// SPDX-License-Identifier: GPL-3.0-or-later",
            "exempt include file {file} must carry the `//` header on line 1"
        );
        assert!(
            read(site).contains(snippet),
            "exempt include file {file} is no longer included from {site}; drop its exemption"
        );
    }

    // Generated/internal directories stay empty of tracked files.
    for empty in ["preserved/", "third-party/src/"] {
        assert!(
            tracked.iter().all(|path| !path.starts_with(empty)),
            "{empty} gained tracked files; extend the in-scope definition"
        );
    }
}

#[test]
fn license_legal_surface_matches_policy() {
    let tracked = license_tracked_files();
    let errors = license_legal_surface_errors(std::path::Path::new("."), &tracked);
    assert!(
        errors.is_empty(),
        "legal-surface violations:\n{}",
        errors.join("\n")
    );
}

fn license_write_fixture(root: &std::path::Path, path: &str, content: &[u8]) {
    let full = root.join(path);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create fixture parent");
    }
    fs::write(&full, content).expect("write fixture");
}

#[test]
fn license_header_checker_rejects_bad_fixtures() {
    let good_root = tempfile::TempDir::new().expect("tempdir");
    let good: &[(&str, &[u8])] = &[
        (
            "good.rs",
            b"//! SPDX-License-Identifier: GPL-3.0-or-later\nfn f() {}\n",
        ),
        (
            "crates/ebpf/src/main.rs",
            b"//! SPDX-License-Identifier: GPL-2.0-only\n#![no_std]\n",
        ),
        (
            "shebang.py",
            b"#!/usr/bin/env python3\n# SPDX-License-Identifier: GPL-3.0-or-later\n",
        ),
        ("plain.py", b"# SPDX-License-Identifier: GPL-3.0-or-later\n"),
        (
            "script.sh",
            b"#!/bin/sh\n# SPDX-License-Identifier: GPL-3.0-or-later\n",
        ),
        (
            "doc.md",
            b"<!-- SPDX-License-Identifier: GPL-3.0-or-later -->\n",
        ),
        (
            "bom.md",
            b"\xef\xbb\xbf<!-- SPDX-License-Identifier: GPL-3.0-or-later -->\n",
        ),
        (
            "crlf.md",
            b"<!-- SPDX-License-Identifier: GPL-3.0-or-later -->\r\n",
        ),
        (
            "crates/ebpf/native/fake.c",
            b"/* SPDX-License-Identifier: GPL-2.0-only */\n",
        ),
        (
            "scripts/native/fake.c",
            b"/* SPDX-License-Identifier: GPL-3.0-or-later */\n",
        ),
        (
            "scripts/native/dump-task-storage.bpf.c",
            b"/* SPDX-License-Identifier: GPL-2.0-only */\n",
        ),
        ("notes.txt", b"no header needed out of scope\n"),
        // Test-input C fixtures are in scope since the 2026-09-27
        // license decision: they carry the app-domain header like any
        // other `.c` source (only out-of-scope paths go headerless).
        (
            "tests/fixtures/bpf-map-defs/mixed.c",
            b"/* SPDX-License-Identifier: GPL-3.0-or-later */\nint probe(void *ctx) { return 0; }\n",
        ),
    ];
    let good_paths: Vec<String> = good
        .iter()
        .map(|(path, content)| {
            license_write_fixture(good_root.path(), path, content);
            path.to_string()
        })
        .collect();
    let accepted = license_check_files(good_root.path(), &good_paths);
    assert!(
        accepted.is_empty(),
        "good fixtures must be accepted:\n{}",
        accepted.join("\n")
    );

    let bad_root = tempfile::TempDir::new().expect("tempdir");
    let bad: &[(&str, &[u8])] = &[
        ("missing.rs", b"fn f() {}\n"),
        (
            "wrong-id.rs",
            b"//! SPDX-License-Identifier: GPL-2.0-only\n",
        ),
        (
            "crates/ebpf/src/main.rs",
            b"//! SPDX-License-Identifier: GPL-3.0-or-later\n",
        ),
        (
            "late.py",
            b"#!/usr/bin/env python3\n# comment\n# SPDX-License-Identifier: GPL-3.0-or-later\n",
        ),
        ("no-header.py", b"#!/usr/bin/env python3\nprint(1)\n"),
        ("plain.sh", b"echo hi\n"),
        ("bad.md", b"# Title without a header\n"),
        (
            "crates/ebpf/native/fake.c",
            b"/* SPDX-License-Identifier: GPL-3.0-or-later */\n",
        ),
        (
            "scripts/native/dump-task-storage.bpf.c",
            b"/* SPDX-License-Identifier: GPL-3.0-or-later */\n",
        ),
        (
            "spike/fake.c",
            b"/* SPDX-License-Identifier: GPL-2.0-only */\n",
        ),
        ("scripts/native/fake.c", b"#define X 1\n"),
        // A headerless test-input C fixture is rejected: the old
        // headerless exemption is gone (see the headed good entry).
        (
            "tests/fixtures/bpf-map-defs/mixed.c",
            b"int probe(void *ctx) { return 0; }\n",
        ),
    ];
    let bad_paths: Vec<String> = bad
        .iter()
        .map(|(path, content)| {
            license_write_fixture(bad_root.path(), path, content);
            path.to_string()
        })
        .collect();
    let reported = license_check_files(bad_root.path(), &bad_paths);
    assert_eq!(
        reported.len(),
        bad.len(),
        "every bad fixture must be reported exactly once: {reported:?}"
    );
    for (path, _) in bad {
        assert!(
            reported.iter().any(|line| line.starts_with(path)),
            "bad fixture {path} was not reported: {reported:?}"
        );
    }
}

#[test]
fn license_rust_include_exemption_is_exact_path() {
    // The `//`-header allowance for `include!`d Rust files covers
    // only the pinned exact paths: with the list empty, every Rust
    // file requires the `//!` header (rustc E0753 rejects `//!`
    // across `include!`, so a future entry re-allows its target).
    let unlisted = license_header_error(
        "src/not_an_include_target.rs",
        b"// SPDX-License-Identifier: GPL-3.0-or-later\nfn f() {}\n",
    );
    assert!(
        unlisted.is_some(),
        "an unlisted Rust file must still require the `//!` header"
    );
    let former = license_header_error(
        "src/inventory/joint_cells_tests.rs",
        b"// SPDX-License-Identifier: GPL-3.0-or-later\nfn f() {}\n",
    );
    assert!(
        former.is_some(),
        "the inlined file is no longer exempt; it requires the `//!` header"
    );
}

/// A part needs no header only while a tracked file includes it and
/// REUSE.toml gives it that file's license.
#[test]
fn license_parts_need_an_includer_and_a_matching_annotation() {
    let annotation = |license: &str| {
        format!(
            "[[annotations]]\npath = [\"src/**/part_*.rs\"]\nprecedence = \"aggregate\"\n\
             SPDX-FileCopyrightText = \"x\"\nSPDX-License-Identifier = \"{license}\"\n"
        )
    };
    let head = "//! SPDX-License-Identifier: GPL-3.0-or-later\n";
    let includes = format!("{head}include!(\"a/part_001.rs\");\n");
    let check = |owner: &str, reuse: &str| {
        let root = tempfile::TempDir::new().expect("tempdir");
        license_write_fixture(root.path(), "src/a.rs", owner.as_bytes());
        license_write_fixture(root.path(), "src/a/part_001.rs", b"fn f() {}\n");
        license_write_fixture(root.path(), "REUSE.toml", reuse.as_bytes());
        let paths = ["src/a.rs".to_string(), "src/a/part_001.rs".to_string()];
        license_check_files(root.path(), &paths)
    };
    assert_eq!(
        check(&includes, &annotation("GPL-3.0-or-later")),
        Vec::<String>::new()
    );
    for (case, owner, reuse) in [
        ("nothing includes it", head, annotation("GPL-3.0-or-later")),
        ("no annotation", includes.as_str(), String::new()),
        (
            "wrong license",
            includes.as_str(),
            annotation("GPL-2.0-only"),
        ),
    ] {
        let found = check(owner, &reuse);
        assert_eq!(found.len(), 1, "{case}: {found:?}");
        assert!(
            found[0].starts_with("src/a/part_001.rs: "),
            "{case}: {found:?}"
        );
    }
}

#[test]
fn license_legal_surface_checker_rejects_bad_fixtures() {
    // A stub tree missing LICENSE, carrying a wrong manifest license, an
    // on-disk removed text, and a file naming a pre-relicense text.
    let root = tempfile::TempDir::new().expect("tempdir");
    license_write_fixture(
        root.path(),
        "LICENSES/GPL-2.0-only.txt",
        b"Version 2, June 1991\n",
    );
    license_write_fixture(root.path(), "Cargo.toml", b"[package]\nlicense = \"MIT\"\n");
    for (manifest, _) in LICENSE_MANIFESTS.iter().skip(1) {
        license_write_fixture(root.path(), manifest, b"[package]\n");
    }
    let removed = LICENSE_REMOVED_TEXTS[0].to_string();
    license_write_fixture(root.path(), &removed, b"old text\n");
    let marker = LICENSE_LEGACY_MARKERS[2].to_string();
    license_write_fixture(root.path(), "notes.md", marker.as_bytes());
    let tracked = vec![
        "LICENSES/GPL-2.0-only.txt".to_string(),
        "Cargo.toml".to_string(),
        removed.clone(),
        "notes.md".to_string(),
    ];
    let errors = license_legal_surface_errors(root.path(), &tracked);
    for want in [
        "LICENSE unreadable",
        "Cargo.toml must declare exactly",
        &format!("{removed} is still tracked"),
        &format!("{removed} still exists on disk"),
        "notes.md names a pre-relicense text",
        "crates/discover/Cargo.toml must declare exactly",
    ] {
        assert!(
            errors.iter().any(|line| line.contains(want)),
            "missing error {want:?}: {errors:?}"
        );
    }
}

#[test]
fn license_provenance_allowlist_names_only_existing_lines() {
    for (path, digest) in LICENSE_PROVENANCE_LINES {
        let text = fs::read_to_string(path).expect("allowlisted provenance file");
        assert!(
            text.lines()
                .any(|line| license_line_digest(line) == *digest),
            "{path}: allowlisted line {digest} no longer exists; remove it"
        );
    }
}

#[test]
fn license_legal_surface_accepts_only_quoted_upstream_provenance_names() {
    let root = tempfile::TempDir::new().expect("tempdir");
    license_write_fixture(root.path(), "LICENSE", b"Version 3, 29 June 2007\n");
    license_write_fixture(
        root.path(),
        "LICENSES/GPL-2.0-only.txt",
        b"Version 2, June 1991\n",
    );
    license_write_fixture(
        root.path(),
        "LICENSES/GPL-2.0-or-later.txt",
        b"Version 2, June 1991\n",
    );
    for (manifest, license) in LICENSE_MANIFESTS {
        license_write_fixture(
            root.path(),
            manifest,
            format!("[package]\nlicense = \"{license}\"\n").as_bytes(),
        );
    }
    let tool = "scripts/offline-dependencies.py";
    let test = "tests/python/test_offline_dependencies.py";
    let other = "scripts/other.py";
    let tracked = vec![tool.to_string(), test.to_string(), other.to_string()];
    let apache = LICENSE_LEGACY_MARKERS[1];
    let mit = LICENSE_LEGACY_MARKERS[0];
    license_write_fixture(
        root.path(),
        tool,
        format!("SHARED_LICENSES = (\"{apache}\", \"{mit}\")\n").as_bytes(),
    );
    license_write_fixture(
        root.path(),
        test,
        format!(
            "(self.shared / \"{apache}\").write_text(\"fixture Apache license\\n\", encoding=\"utf-8\")\n\
             (self.shared / \"{mit}\").write_text(\"fixture MIT license\\n\", encoding=\"utf-8\")\n"
        )
        .as_bytes(),
    );
    license_write_fixture(root.path(), other, b"# no legacy text\n");
    assert!(
        license_legal_surface_errors(root.path(), &tracked).is_empty(),
        "quoted upstream provenance filenames must be accepted in the two exact tools"
    );

    for (path, content) in [
        (tool, format!("# this project uses {mit}\n")),
        (tool, format!("PROJECT_LICENSE = \"{mit}\"\n")),
        (tool, format!("PROJECT_LICENSE = (\"{mit}\")\n")),
        (tool, format!("SHARED_LICENSES = (\"{mit}\",)\n")),
        (test, format!("license = \"{apache}\"\n")),
        (
            test,
            format!("# this project uses {}\n", LICENSE_LEGACY_MARKERS[2]),
        ),
        (other, format!("UPSTREAM = \"{apache}\"\n")),
    ] {
        license_write_fixture(root.path(), path, content.as_bytes());
        assert!(
            license_legal_surface_errors(root.path(), &tracked)
                .iter()
                .any(|error| error == &format!("{path} names a pre-relicense text")),
            "{path} must not gain a general legacy-license exemption"
        );
        license_write_fixture(root.path(), path, b"# no legacy text\n");
    }
}

// Upstream CycloneDX schemas (controller ruling 2026-11-09 09:45):
// byte-identical Apache-2.0 files that the project fixtures glob would
// otherwise attribute to us, so an `override` annotation reattributes
// exactly these paths to upstream. Their own `$comment` fields name the
// license but no holder; the upstream LICENSE appendix names
// "Copyright OWASP Foundation", and the ruling's holder text covers it.
const LICENSE_CYCLONEDX_SCHEMAS: &[&str] = &[
    "docs/schema/bom-1.6.schema.json",
    "docs/schema/jsf-0.82.schema.json",
    "docs/schema/spdx.schema.json",
];
const LICENSE_CYCLONEDX_COPYRIGHT: &str = "OWASP Foundation and the CycloneDX contributors";

struct LicenseReuseAnnotation {
    paths: Vec<String>,
    precedence: String,
    copyright: String,
    license: String,
}

// Minimal REUSE.toml reader: splits `[[annotations]]` blocks and pulls the
// path list plus the precedence/license/copyright fields. The file is
// machine-regular; anything unexpected fails the contract loudly.
fn license_reuse_annotations(text: &str) -> Vec<LicenseReuseAnnotation> {
    let mut blocks: Vec<Vec<&str>> = Vec::new();
    for line in text.lines() {
        if line.trim() == "[[annotations]]" {
            blocks.push(Vec::new());
        } else if let Some(block) = blocks.last_mut() {
            block.push(line);
        }
    }
    blocks
        .iter()
        .map(|block| {
            let mut paths = Vec::new();
            let mut in_paths = false;
            let mut precedence = String::new();
            let mut copyright = String::new();
            let mut license = String::new();
            for line in block {
                let line = line.trim();
                if let Some(rest) = line.strip_prefix("path") {
                    // Both TOML shapes occur: multi-line `path = [` lists
                    // (entries on the following lines) and single-line
                    // `path = ["..."]` lists (the committed `.log`
                    // annotation uses it), so entries on this line are
                    // parsed too instead of silently dropping the block.
                    let rest = rest.trim().trim_start_matches('=').trim();
                    assert!(rest.starts_with('['), "unexpected REUSE path line: {line}");
                    let rest = rest.strip_prefix('[').unwrap_or("").trim();
                    in_paths = true;
                    for chunk in rest.split(',') {
                        let chunk = chunk.trim();
                        let (chunk, closed) = match chunk.strip_suffix(']') {
                            Some(chunk) => (chunk.trim(), true),
                            None => (chunk, false),
                        };
                        if let Some(entry) = chunk
                            .strip_prefix('"')
                            .and_then(|entry| entry.strip_suffix('"'))
                            && !entry.is_empty()
                        {
                            paths.push(entry.to_string());
                        }
                        if closed {
                            in_paths = false;
                            break;
                        }
                    }
                    continue;
                }
                if in_paths {
                    if line.starts_with(']') {
                        in_paths = false;
                    } else if let Some(entry) = line.strip_prefix('"') {
                        if let Some(entry) = entry.strip_suffix("\",") {
                            paths.push(entry.to_string());
                        } else if let Some(entry) = entry.strip_suffix('"') {
                            paths.push(entry.to_string());
                        }
                    }
                    continue;
                }
                for (key, slot) in [
                    ("precedence", &mut precedence),
                    ("SPDX-FileCopyrightText", &mut copyright),
                    ("SPDX-License-Identifier", &mut license),
                ] {
                    if let Some(value) = line.strip_prefix(key) {
                        let value = value.trim().trim_start_matches('=').trim();
                        *slot = value.trim_matches('"').to_string();
                    }
                }
            }
            assert!(
                !paths.is_empty(),
                "REUSE annotation block parsed with no paths: {block:?}"
            );
            LicenseReuseAnnotation {
                paths,
                precedence,
                copyright,
                license,
            }
        })
        .collect()
}

#[test]
fn license_reuse_annotations_parse_single_line_paths() {
    // The committed `.log` annotation uses the single-line `path = [...]`
    // TOML shape; the reader must parse its entries instead of silently
    // swallowing the block (precedence/license/copyright included).
    let text = "[[annotations]]\n\
        path = [\"tests/fixtures/**/*.log\"]\n\
        precedence = \"aggregate\"\n\
        SPDX-FileCopyrightText = \"2026 Denis Mingulov <denis@mingulov.com>\"\n\
        SPDX-License-Identifier = \"GPL-3.0-or-later\"\n";
    let annotations = license_reuse_annotations(text);
    assert_eq!(annotations.len(), 1, "one annotation block");
    assert_eq!(
        annotations[0].paths,
        vec!["tests/fixtures/**/*.log".to_string()],
        "single-line paths must be parsed"
    );
    assert_eq!(annotations[0].precedence, "aggregate");
    assert_eq!(
        annotations[0].license, "GPL-3.0-or-later",
        "single-line blocks must keep their license"
    );
}

fn license_reuse_segment_matches(pattern: &str, name: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == name;
    }
    let mut chunks = pattern.split('*');
    let first = chunks.next().unwrap_or("");
    if !name.starts_with(first) {
        return false;
    }
    let mut rest = &name[first.len()..];
    let mut last = "";
    for chunk in chunks {
        last = chunk;
        if chunk.is_empty() {
            continue;
        }
        match rest.find(chunk) {
            Some(index) => rest = &rest[index + chunk.len()..],
            None => return false,
        }
    }
    last.is_empty() || name.ends_with(last)
}

// REUSE path-pattern matcher for the shapes this file uses: exact paths,
// `*` inside one segment, and `**` for any depth.
fn license_reuse_pattern_matches(pattern: &str, path: &str) -> bool {
    fn segments_match(pattern: &[&str], path: &[&str]) -> bool {
        match pattern.split_first() {
            None => path.is_empty(),
            Some((head, rest)) if *head == "**" => {
                (0..=path.len()).any(|skip| segments_match(rest, &path[skip..]))
            }
            Some((head, rest)) => match path.split_first() {
                None => false,
                Some((first, tail)) => {
                    license_reuse_segment_matches(head, first) && segments_match(rest, tail)
                }
            },
        }
    }
    segments_match(
        &pattern.split('/').collect::<Vec<_>>(),
        &path.split('/').collect::<Vec<_>>(),
    )
}

#[test]
fn license_reuse_segments_without_a_star_match_exactly() {
    let pattern = "crates/ebpf/src/**/part_*.rs";
    assert!(license_reuse_pattern_matches(
        pattern,
        "crates/ebpf/src/main/part_001.rs"
    ));
    assert!(!license_reuse_pattern_matches(
        pattern,
        "crates/ebpf-common/src/tests/part_001.rs"
    ));
}

#[test]
fn license_reuse_attributes_cyclonedx_schemas_to_upstream() {
    let text = fs::read_to_string("REUSE.toml").expect("REUSE.toml must be readable");
    let annotations = license_reuse_annotations(&text);
    assert!(
        !annotations.is_empty(),
        "REUSE.toml must carry [[annotations]] blocks"
    );
    for schema in LICENSE_CYCLONEDX_SCHEMAS {
        // The file must stay byte-identical upstream JSON (an object,
        // with no stamped SPDX line), ...
        let content = fs::read_to_string(schema).expect("schema fixture must be readable");
        assert!(
            content.starts_with('{'),
            "{schema} must start with '{{', not a stamped header"
        );
        assert!(
            !content.contains("SPDX-License-Identifier"),
            "{schema} must not carry a stamped SPDX header"
        );
        // ... and resolve through REUSE.toml to the upstream license.
        let matching: Vec<&LicenseReuseAnnotation> = annotations
            .iter()
            .filter(|annotation| {
                annotation
                    .paths
                    .iter()
                    .any(|pattern| license_reuse_pattern_matches(pattern, schema))
            })
            .collect();
        assert!(
            matching
                .iter()
                .any(|annotation| annotation.precedence == "aggregate"
                    && annotation.license == "GPL-3.0-or-later"),
            "{schema} must still match the project fixtures glob (the conflict the override resolves)"
        );
        let overrides: Vec<&&LicenseReuseAnnotation> = matching
            .iter()
            .filter(|annotation| annotation.precedence == "override")
            .collect();
        assert_eq!(
            overrides.len(),
            1,
            "{schema} must match exactly one override annotation"
        );
        assert_eq!(
            overrides[0].license, "Apache-2.0",
            "{schema} must resolve to Apache-2.0"
        );
        assert_eq!(
            overrides[0].copyright, LICENSE_CYCLONEDX_COPYRIGHT,
            "{schema} must resolve to the upstream holder"
        );
    }
    // REUSE resolves the license id against LICENSES/.
    let apache =
        fs::read_to_string("LICENSES/Apache-2.0.txt").expect("LICENSES/Apache-2.0.txt must exist");
    assert!(
        apache.contains("Version 2.0, January 2004"),
        "LICENSES/Apache-2.0.txt lacks its canonical version marker"
    );
    let tracked = license_tracked_files();
    assert!(
        tracked.iter().any(|path| path == "LICENSES/Apache-2.0.txt"),
        "LICENSES/Apache-2.0.txt must be tracked"
    );
}

const SEMANTIC_CAPTURE_TESTS: &str = "src/semantic_capture/tests.rs";
const SEMANTIC_VALIDATION_TEST_CHILD: &str =
    "src/semantic_capture/tests/custody_chain_tests/semantic_validation.rs";
const OWNER_ADMISSION_TEST_CHILD: &str =
    "src/semantic_capture/tests/custody_chain_tests/owner_admission.rs";
const SUCCESSOR_REPLAY_TEST_CHILD: &str =
    "src/semantic_capture/tests/custody_chain_tests/owner_admission/successor_replay.rs";
const NATIVE_PRODUCER_TEST_CHILD: &str = transport_boundaries::NATIVE_PRODUCER_TEST_CHILD;
const ROOT_PROOF_TEST_CHILD: &str = transport_boundaries::ROOT_PROOF_TEST_CHILD;
const JOINT_D4_BIRTHS_REACH_TEST_CHILD: &str =
    transport_boundaries::JOINT_D4_BIRTHS_REACH_TEST_CHILD;
