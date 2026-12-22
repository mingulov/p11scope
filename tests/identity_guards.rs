//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Identity guard rails: held-descriptor hashing, device-domain separation,
//! and file learning never arming outside system scope. Tests only; this
//! packet touches no product file. The `makedev` verdict pins live in
//! `tests/identity_makedev.rs`; both targets share `identity_guards/scan`.
//!
//! Each guard pins its production function and carries an executed negative
//! control proving it can fail:
//!
//! - `held_fd_pin_survives_ancestor_swap` pins the held-fd rule behind
//!   [`KernelSelfMappingProbe::kernel_maps_key`] and
//!   `scripts/mapped-provider-pin.py` (hash and privately map the same
//!   held fd, never reopen by pathname). Control: the swapped pathname
//!   pins a different digest, so a path-reopening implementation fails.
//! - `device_domains_*` pins [`scopekit_identity::dev::MapsDev::to_kernel`] over recorded live btrfs
//!   pairs (maps device vs fstat device). Controls: the major-0 layout
//!   coincidence and the ext4 same-pairs control.
//! - `non_system_scopes_never_arm_file_learning` pins the scope gate in
//!   `Engine::start_file_learning` (first, before any arming step) and
//!   its single production call site. Control: the gate predicate fails
//!   a gate-less sample.
use scopekit_heldfile::UnboundedProbeBudget;
use scopekit_identity::file::probe::{KernelSelfMappingProbe, SelfMappingProbe};
use scopekit_procfs::maps::Device;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::io::AsRawFd as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "identity_guards/scan.rs"]
mod scan;

use scan::split_sources;
use scan::{
    Hit, enclosing_fn, fn_defined_on, hits_in_file, is_ident_byte, match_brace, production_hits,
    repo_root, scan_text, single_item_inner_in_file, strip_code,
};

/// Verify the single production arming call over split-aware chunks:
/// exactly one non-definition hit whose chunk context carries its
/// Detailed-only switch. Returns the hit's file and function.
/// Chunk coordinates stay inside the chunk they index, so a call
/// that a split moved keeps its context.
fn verify_run_arming_call(chunks: &[split_sources::Chunk]) -> Result<(String, String), String> {
    let mut found = Vec::new();
    for chunk in chunks {
        let file = scan_text(&chunk.file, &chunk.text);
        for hit in hits_in_file(&file, "start_file_learning") {
            if hit.text.contains("fn start_file_learning") {
                continue;
            }
            let end = hit.line_no.min(file.lines.len());
            let start = hit.line_no.saturating_sub(9);
            let context = file.lines[start..end].join("\n");
            if !context.contains("file_learning_armed") {
                return Err(format!(
                    "the arming call left its `file_learning_armed(policy)` (Detailed-only) switch ({}:{})",
                    hit.rel, hit.line_no
                ));
            }
            found.push((hit.rel.clone(), hit.func.clone()));
        }
    }
    if found.len() != 1 {
        return Err(format!(
            "expected the single production arming call, found {}: {:?}",
            found.len(),
            found
                .iter()
                .map(|(rel, func)| format!("{rel} in `{func}`"))
                .collect::<Vec<_>>()
        ));
    }
    let (rel, func) = found.into_iter().next().expect("checked above");
    if func != "capture_with_host" {
        return Err(format!(
            "the arming call moved to `{func}`; re-pin file and function, keeping the Detailed-only switch"
        ));
    }
    Ok((rel, func))
}

fn write_fixture_file(dir: &tempfile::TempDir, rel: &str, text: &str) {
    let path = dir.path().join(rel);
    std::fs::create_dir_all(path.parent().expect("fixture parent")).expect("fixture dirs");
    std::fs::write(&path, text).expect("fixture writes");
}

/// Killing fixture: the filesystem gate sits in a later item while
/// the bridge body is empty; the parser-located body must not see it.
#[test]
fn bridge_gate_check_rejects_gate_outside_bridge() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "struct MappedFile;\n\nimpl MappedFile {\n    fn key_is_identity(&self) {\n    }\n\n    fn innocent_later_item(&self) {\n        let _ = KEY_IS_IDENTITY_FILESYSTEMS;\n    }\n}\n",
    );
    let body = split_sources::item_inner_at(dir.path(), "src/fx.rs", "MappedFile::key_is_identity");
    assert!(!body.contains("KEY_IS_IDENTITY_FILESYSTEMS"));
}

/// Killing fixture: the scope gate and arming step sit in a later
/// item while the learner body is empty.
#[test]
fn learner_gate_check_rejects_gate_outside_learner() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "struct Engine;\n\nimpl Engine {\n    fn start_file_learning(&mut self) {\n    }\n\n    fn innocent_later_item(&mut self) {\n        if !matches!(self.inputs.scope(), Scope::System) {\n            return;\n        }\n        FileLearner::start();\n    }\n}\n",
    );
    let body = split_sources::item_inner_at(dir.path(), "src/fx.rs", "Engine::start_file_learning");
    assert!(!gate_returns_before_arm(&body));
}

/// The non-member privacy guard: file learning arms for system scope only,
/// so a non-member opening a provider during a `run` (cgroup scope) is
/// never staged. The unit twin `learned_unavailable_files_a_named_gap`
/// pins the Pid behaviour; this guard pins the structural gate, which
/// covers every non-System scope including run's, plus the single
/// production call site behind the Detailed-only switch.
///
/// Pins `Engine::start_file_learning` (`src/discovery/engine.rs`) and its
/// call in `capture_with_host` (`src/run.rs`).
#[test]
fn non_system_scopes_never_arm_file_learning() {
    let body = single_item_inner_in_file("src/discovery/engine.rs", "Engine::start_file_learning");
    assert!(
        gate_returns_before_arm(&body),
        "`Engine::start_file_learning` must return for non-System scopes before any arming \
         step (learner start, `*_rx = Some`, gap filing)",
    );
    let calls: Vec<Hit> = production_hits("start_file_learning")
        .into_iter()
        .filter(|hit| !hit.text.contains("fn start_file_learning"))
        .collect();
    assert_eq!(
        calls.len(),
        1,
        "expected the single production arming call; a new call site arms learning from a \
         new flow and must be reviewed: {:?}",
        calls
            .iter()
            .map(|hit| format!("{}:{} in `{}`", hit.rel, hit.line_no, hit.func))
            .collect::<Vec<_>>(),
    );
    let chunks = split_sources::production_chunks("src/run.rs");
    let (rel, func) = verify_run_arming_call(&chunks).expect("run arming call wiring holds");
    assert_eq!(
        (rel.as_str(), func.as_str()),
        (calls[0].rel.as_str(), calls[0].func.as_str()),
        "tree scan and chunk scan disagree on the arming call"
    );
    assert_eq!(
        func, "capture_with_host",
        "the arming call moved; re-pin file and function, keeping the Detailed-only switch"
    );
}

/// Killing test: the arming call moves to a split child at a
/// child-local line, while the root holds filler lines. Chunk
/// coordinates find the call and its switch; indexing the
/// concatenated text by the child-local line reads the filler
/// instead (the old defect, demonstrated below).
#[test]
fn arming_call_verdict_survives_a_split_child() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    let root = dir.path().join("src/run.rs");
    std::fs::create_dir_all(root.parent().expect("src dir")).expect("src creates");
    let mut root_text = String::from("mod part;\n");
    for index in 0..30 {
        root_text.push_str(&format!("fn filler{index:02}() {{}}\n"));
    }
    std::fs::write(&root, &root_text).expect("root writes");
    let child = dir.path().join("src/run/part.rs");
    std::fs::create_dir_all(child.parent().expect("child dir")).expect("child dir creates");
    std::fs::write(
        &child,
        "//! split-from: src/run.rs\nfn capture_with_host() {\n    let armed = file_learning_armed(policy);\n    start_file_learning();\n}\n",
    )
    .expect("child writes");
    let chunks = split_sources::production_chunks_at(dir.path(), "src/run.rs")
        .expect("fixture graph validates");
    let (rel, func) = verify_run_arming_call(&chunks).expect("verdict holds");
    assert_eq!(rel, "src/run/part.rs");
    assert_eq!(func, "capture_with_host");
    // The old defect: the child-local line 4 indexes filler in the
    // concatenated text, so the switch check reads the wrong lines.
    let concat = split_sources::join_chunk_texts(
        &split_sources::read_chunks_at(dir.path(), "src/run.rs").expect("fixture reads"),
    );
    let lines: Vec<&str> = concat.lines().collect();
    let wrong = lines[4usize.saturating_sub(9)..4usize.min(lines.len())].join("\n");
    assert!(
        !wrong.contains("file_learning_armed"),
        "concatenated indexing must miss the moved switch, proving the old defect"
    );
}

/// Negative fixtures for the arming verdict: a call without its
/// switch, a second call, and a call outside the pinned function
/// must each fail the verdict.
fn arming_fixture(dir: &tempfile::TempDir, bodies: &[(&str, &str, &str)]) {
    let root = dir.path().join("src/run.rs");
    std::fs::create_dir_all(root.parent().expect("src dir")).expect("src creates");
    let mut root_text = String::new();
    for (name, _, _) in bodies {
        root_text.push_str(&format!("mod {name};\n"));
    }
    root_text.push_str("fn root() {}\n");
    std::fs::write(&root, root_text).expect("root writes");
    for (name, body, header) in bodies {
        let child = dir.path().join(format!("src/run/{name}.rs"));
        std::fs::create_dir_all(child.parent().expect("child dir")).expect("child dir creates");
        std::fs::write(&child, format!("{header}\n{body}")).expect("child writes");
    }
}

const SPLIT_HEADER: &str = "//! split-from: src/run.rs";

#[test]
fn arming_verdict_rejects_a_call_without_its_switch() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    arming_fixture(
        &dir,
        &[(
            "part",
            "fn capture_with_host() {\n    start_file_learning();\n}\n",
            SPLIT_HEADER,
        )],
    );
    let chunks =
        split_sources::production_chunks_at(dir.path(), "src/run.rs").expect("fixture validates");
    assert!(verify_run_arming_call(&chunks).is_err());
}

#[test]
fn arming_verdict_rejects_a_second_call() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    arming_fixture(
        &dir,
        &[
            (
                "part",
                "fn capture_with_host() {\n    let armed = file_learning_armed(policy);\n    start_file_learning();\n}\n",
                SPLIT_HEADER,
            ),
            (
                "extra",
                "fn capture_with_host() {\n    let armed = file_learning_armed(policy);\n    start_file_learning();\n}\n",
                SPLIT_HEADER,
            ),
        ],
    );
    let chunks =
        split_sources::production_chunks_at(dir.path(), "src/run.rs").expect("fixture validates");
    assert!(verify_run_arming_call(&chunks).is_err());
}

#[test]
fn arming_verdict_rejects_a_call_outside_the_pinned_function() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    arming_fixture(
        &dir,
        &[(
            "part",
            "fn elsewhere() {\n    let armed = file_learning_armed(policy);\n    start_file_learning();\n}\n",
            SPLIT_HEADER,
        )],
    );
    let chunks =
        split_sources::production_chunks_at(dir.path(), "src/run.rs").expect("fixture validates");
    assert!(verify_run_arming_call(&chunks).is_err());
}

/// True when `body` (of `start_file_learning`) gates on the System-only
/// scope check and returns before any arming step. `return` must be the
/// keyword, not part of a longer identifier.
fn gate_returns_before_arm(body: &str) -> bool {
    const GATE: &str = "!matches!(self.inputs.scope(), Scope::System)";
    const ARM_MARKERS: [&str; 4] = [
        "FileLearner::start",
        "file_learner = Some",
        "learned_rx = Some",
        "mark_partial",
    ];
    let Some(gate) = body.find(GATE) else {
        return false;
    };
    let Some(first_arm) = ARM_MARKERS
        .iter()
        .filter_map(|marker| body.find(marker))
        .min()
    else {
        return false;
    };
    if first_arm < gate {
        return false;
    }
    has_return_keyword(&body[gate..first_arm])
}

fn has_return_keyword(span: &str) -> bool {
    let bytes = span.as_bytes();
    let mut i = 0;
    while i + 6 <= bytes.len() {
        if bytes[i..].starts_with(b"return")
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
            && bytes.get(i + 6).is_none_or(|next| !is_ident_byte(*next))
        {
            return true;
        }
        i += 1;
    }
    false
}

struct PinOutput {
    sha256: String,
    maps_major: u64,
    maps_minor: u64,
    ino: u64,
}

fn pin_script() -> PathBuf {
    repo_root().join("scripts/mapped-provider-pin.py")
}

fn parse_pin_json(stdout: &[u8]) -> PinOutput {
    let value: serde_json::Value =
        serde_json::from_slice(stdout).expect("the pin script prints one JSON object");
    PinOutput {
        sha256: value["sha256"].as_str().expect("sha256 field").to_string(),
        maps_major: value["mapping"]["dev"][0].as_u64().expect("maps major"),
        maps_minor: value["mapping"]["dev"][1].as_u64().expect("maps minor"),
        ino: value["ino"].as_u64().expect("ino field"),
    }
}

fn run_pin_script(cmd: &mut Command) -> PinOutput {
    let output = cmd.output().expect("python3 runs the pin script");
    assert!(
        output.status.success(),
        "the pin script failed: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    parse_pin_json(&output.stdout)
}

/// Pin through a pathname (the script's ordinary interface).
fn pin_path(path: &Path) -> PinOutput {
    let mut cmd = Command::new("python3");
    cmd.arg("-I").arg(pin_script()).arg(path);
    run_pin_script(&mut cmd)
}

/// Pin through the held descriptor itself: the child inherits only this
/// fd (its `CLOEXEC` cleared in `pre_exec`) and the script opens it as
/// `/dev/fd/N`, so every byte hashed and every mapping anchored comes
/// from the held file, never from a pathname re-resolution.
fn pin_held_fd(held: &std::fs::File) -> PinOutput {
    let fd = held.as_raw_fd();
    let mut cmd = Command::new("python3");
    cmd.arg("-I").arg(pin_script()).arg(format!("/dev/fd/{fd}"));
    unsafe {
        cmd.pre_exec(move || {
            // SAFETY: runs after `fork`, before `exec`; `fcntl` is
            // async-signal-safe; touches only our own fd.
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    run_pin_script(&mut cmd)
}

/// Held-fd hashing vs path reopen across an ancestor swap. Pins the
/// production rule: hash and privately map the same held fd
/// (`KernelSelfMappingProbe::kernel_maps_key` plus the pin script's rule),
/// never reopen a held object by its pathname. Fixture shape follows the
/// fanotify ancestor-swap twin: the ancestor directory is renamed away
/// and its name is symlinked at a decoy, so the pathname now spells a
/// different live file.
///
/// Negative control (executed below): the swapped pathname pins a
/// different digest, so pointed at `File::open(path)` this guard reports
/// the wrong file and fails.
#[test]
fn held_fd_pin_survives_ancestor_swap() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    let ancestor = dir.path().join("real");
    let decoy = dir.path().join("evil");
    std::fs::create_dir(&ancestor).expect("ancestor creates");
    std::fs::create_dir(&decoy).expect("decoy creates");
    let path = ancestor.join("provider.so");
    let original: Vec<u8> = [&b"held-provider-original-v1\n"[..]; 64].concat();
    let swapped: Vec<u8> = [&b"swapped-provider-evil-v2\n"[..]; 200].concat();
    std::fs::write(&path, &original).expect("original writes");
    std::fs::write(decoy.join("provider.so"), &swapped).expect("decoy writes");
    let expected = std::fs::metadata(&path).expect("original stats");

    // Baseline through the production rule, before the swap. The probe
    // and the script must agree: both read the same held file.
    let baseline = pin_path(&path);
    let held = std::fs::File::open(&path).expect("held fd opens");
    let probe = KernelSelfMappingProbe;
    let mut budget = UnboundedProbeBudget;
    let key = probe
        .kernel_maps_key(&held, &mut budget)
        .map(p11scope_manifest::identity::maps_object_key)
        .expect("the probe maps the held fd");
    assert_eq!(
        (key.device.major, key.device.minor, key.inode),
        (baseline.maps_major, baseline.maps_minor, expected.ino()),
        "probe and script agree on the held file before the swap",
    );

    // The swap: rename the ancestor away, symlink its name at the decoy.
    let moved = dir.path().join("real.moved");
    std::fs::rename(&ancestor, &moved).expect("ancestor renames away");
    std::os::unix::fs::symlink(&decoy, &ancestor).expect("decoy symlinks in");
    let swapped_meta = std::fs::metadata(&path).expect("swapped pathname stats");
    assert_ne!(
        swapped_meta.ino(),
        expected.ino(),
        "the fixture really swapped the pathname onto another file",
    );

    // Held-fd facts still describe the ORIGINAL file.
    let held_pin = pin_held_fd(&held);
    assert_eq!(
        held_pin.sha256, baseline.sha256,
        "held-fd hash is swap-immune",
    );
    assert_eq!(
        (held_pin.maps_major, held_pin.maps_minor, held_pin.ino),
        (baseline.maps_major, baseline.maps_minor, expected.ino()),
        "held-fd maps anchor is swap-immune",
    );
    assert_eq!(
        probe
            .kernel_maps_key(&held, &mut budget)
            .map(p11scope_manifest::identity::maps_object_key),
        Some(key),
        "held-fd probe key is swap-immune",
    );

    // A path reopen sees the swapped bytes instead.
    let swapped_pin = pin_path(&path);
    assert_ne!(
        swapped_pin.sha256, baseline.sha256,
        "control: the swapped pathname pins different bytes, proving the fixture swaps",
    );
    assert_eq!(
        swapped_pin.ino,
        swapped_meta.ino(),
        "control: the path pin follows the pathname to the decoy",
    );
}

/// Recorded live device pairs `(maps_major, maps_minor, fstat_major,
/// fstat_minor)`, captured 2026-11-14 on host `lu26` (kernel
/// 7.0.0-43-generic) via `scripts/mapped-provider-pin.py`: the `mapping`
/// device is what `/proc/self/maps` renders for a private mapping of the
/// file, the `file_identity` device is its fstat `st_dev` decoded with
/// `os.major`/`os.minor`. Full outputs are filed with the packet evidence
/// (`device-pairs-provenance.log`). Both rows are btrfs (subvolumes `@`
/// and `@home`); no overlay mount was obtainable from this unprivileged
/// lane (user namespaces are AppArmor-restricted, no container access),
/// and the anonymous `0:N` shape below is exactly the overlay/btrfs
/// shape: the maps device is filesystem-level (same `0:35` on both
/// subvolumes) while fstat carries the per-subvolume anonymous device.
const BTRFS_RECORDED: [(u64, u64, u32, u32); 2] = [(0, 35, 0, 37), (0, 35, 0, 47)];

/// Maps identity and fstat identity are separate device domains: on the
/// recorded btrfs pairs the rendered pairs differ, so the kernel word
/// and the fstat word differ too. A domain-mixing comparison (treating
/// one as the other) fails here.
///
/// Pins `MapsDev::to_kernel` (`crates/shared/scopekit-identity/src/dev.rs`).
#[test]
fn device_domains_recorded_btrfs_pairs_differ() {
    for (maps_major, maps_minor, fstat_major, fstat_minor) in BTRFS_RECORDED {
        let st_dev = libc::makedev(fstat_major, fstat_minor);
        assert_eq!(
            (libc::major(st_dev), libc::minor(st_dev)),
            (fstat_major, fstat_minor),
            "the recorded userspace decode is faithful",
        );
        let maps = Device {
            major: maps_major,
            minor: maps_minor,
        };
        assert_ne!(
            (maps.major, maps.minor),
            (u64::from(fstat_major), u64::from(fstat_minor)),
            "maps and fstat render different pairs on btrfs",
        );
        assert_ne!(
            scopekit_identity::dev::MapsDev::from(maps)
                .to_kernel()
                .word(),
            st_dev,
            "the kernel word and the fstat word differ across domains",
        );
    }
}

/// Why the btrfs trap is silent: on major-0/minor<256 devices the two
/// layouts agree numerically (see the `KernelDev::decode` docs), so a
/// domain-mixing comparison passes on btrfs-shaped devices and fails
/// everywhere else. Pin the coincidence so the row above is read as
/// structure (different minors), never as layout.
#[test]
fn device_domains_major_zero_layout_coincidence_is_pinned() {
    assert_eq!(
        scopekit_identity::dev::MapsDev {
            major: 0,
            minor: 35
        }
        .to_kernel()
        .word(),
        35
    );
    assert_eq!(libc::makedev(0, 35), 35);
}

/// Same-shape control on an identity-filesystem device: the rendered
/// pairs agree (which is why `key_is_identity` may compare them there),
/// but the raw words still differ (kernel word vs userspace word), so a
/// raw-word comparison is wrong even where pairs agree.
#[test]
fn device_domains_ext4_control_agrees_pairs_only() {
    let st_dev = libc::makedev(8, 1);
    assert_eq!((libc::major(st_dev), libc::minor(st_dev)), (8, 1));
    assert_eq!(
        scopekit_identity::dev::MapsDev { major: 8, minor: 1 }
            .to_kernel()
            .word(),
        (8 << 20) | 1
    );
    assert_ne!(
        scopekit_identity::dev::MapsDev { major: 8, minor: 1 }
            .to_kernel()
            .word(),
        st_dev,
        "raw words differ even where the pairs agree",
    );
}

/// [`production_hits`] over inline text, for the matcher self-tests.
fn production_hits_on_text(text: &str, needle: &str) -> Vec<(usize, String, String)> {
    hits_in_file(&scan_text("sample.rs", text), needle)
        .into_iter()
        .map(|hit| (hit.line_no, hit.func, hit.text))
        .collect()
}

#[test]
fn scan_machinery_strips_comments_strings_and_chars() {
    let text = r##"fn prod() -> u64 {
// a `makedev(` mention in a line comment
/// a `makedev(` mention in a doc comment
/* a `makedev(` mention
   in a block comment */
    let open = "a brace { and makedev( in a string";
    let raw = r#"another { and makedev( in a raw string"#;
    let tick: char = '{';
    let wide: char = '界';
    let _ = (tick, wide);
    0x801
}
fn with_lifetime<'a>(x: &'a u64) -> u64 {
    *x
}
"##;
    let stripped = strip_code(text);
    assert!(
        !stripped.contains("makedev("),
        "comments and strings hide nothing:\n{stripped}"
    );
    assert!(
        stripped.contains("let open"),
        "code lines survive:\n{stripped}"
    );
    assert!(
        stripped.contains("with_lifetime"),
        "lifetimes are not chars:\n{stripped}"
    );
    assert!(
        !stripped.contains('界'),
        "multibyte chars are stripped too:\n{stripped}"
    );
    assert_eq!(
        stripped.lines().count(),
        text.lines().count(),
        "line numbers still line up"
    );
    // The braces left are the real ones: both function bodies match.
    let file = scan_text("sample.rs", text);
    let first_open = file.stripped.find('{').expect("first body opens");
    let first_close = match_brace(&file.stripped, first_open).expect("first body closes");
    assert!(
        file.stripped[first_open..=first_close].contains("let open"),
        "string braces never join the depth count"
    );
}

#[test]
fn scan_machinery_ranges_cover_test_items_only() {
    let text = r#"fn prod_bridge() -> u64 {
    libc::makedev(8, 1)
}
#[cfg(test)]
mod tests {
    fn helper() -> u64 {
        libc::makedev(0, 1)
    }
    #[test]
    fn twin() {
        assert_eq!(libc::makedev(0, 1), 1);
    }
}
#[test]
fn loose_twin() {
    let _ = libc::makedev(0, 2);
}
"#;
    assert_eq!(
        production_hits_on_text(text, "makedev(")
            .iter()
            .map(|(line, func, _)| (*line, func.clone()))
            .collect::<Vec<_>>(),
        vec![(2, "prod_bridge".to_string())],
        "only the production site is visible",
    );
    // Negative control: without the `mod tests` wrapper the helper is
    // production code, and the matcher sees it.
    let unwrapped = text.replace("#[cfg(test)]\nmod tests {\n", "").replace(
        "    #[test]\n    fn twin() {\n        assert_eq!(libc::makedev(0, 1), 1);\n    }\n}\n",
        "#[test]\nfn twin() {\n    assert_eq!(libc::makedev(0, 1), 1);\n}\n",
    );
    let funcs: Vec<String> = production_hits_on_text(&unwrapped, "makedev(")
        .iter()
        .map(|(_, func, _)| func.clone())
        .collect();
    assert_eq!(funcs, vec!["prod_bridge".to_string(), "helper".to_string()]);
}

#[test]
fn scan_machinery_finds_enclosing_fn() {
    assert_eq!(
        fn_defined_on("    pub(crate) fn gated() {"),
        Some("gated".to_string())
    );
    assert_eq!(
        fn_defined_on("async unsafe fn mixed() {"),
        Some("mixed".to_string())
    );
    assert_eq!(
        fn_defined_on("fn generic<T>(x: T) {"),
        Some("generic".to_string())
    );
    assert_eq!(fn_defined_on("    let callback: fn(u32);"), None);
    assert_eq!(fn_defined_on(&strip_code("    // fn commented() {")), None);
    let file = scan_text(
        "sample.rs",
        "fn outer() {\n    let x = 1;\n    fn inner() {\n        let y = 2;\n    }\n}\n",
    );
    // The sample has no comments, so stripped lines equal the originals.
    assert_eq!(enclosing_fn(&file, 1), Some("outer".to_string()));
    assert_eq!(enclosing_fn(&file, 3), Some("inner".to_string()));
    assert_eq!(enclosing_fn(&file, 5), Some("outer".to_string()));
}

#[test]
fn arming_gate_predicate_fires_only_on_gated_bodies() {
    let gated = "fn start_file_learning(&mut self) {\n    if !matches!(self.inputs.scope(), Scope::System) {\n        return;\n    }\n    \
         match FileLearner::start() {\n        Ok((learner, rx)) => {\n            self.file_learner = Some(learner);\n        }\n    }\n}\n";
    assert!(gate_returns_before_arm(gated), "the gated shape passes");
    // Negative controls: no gate, a gate after the arming step, and a
    // `return` that is only part of an identifier.
    let ungated = gated.replace(
        "    if !matches!(self.inputs.scope(), Scope::System) {\n        return;\n    }\n",
        "",
    );
    assert_ne!(ungated, gated, "the control really removes the gate");
    assert!(!gate_returns_before_arm(&ungated), "a gate-less body fails");
    let late_gate = "fn start_file_learning(&mut self) {\n    self.file_learner = Some(learner);\n    \
         if !matches!(self.inputs.scope(), Scope::System) {\n        return;\n    }\n}\n";
    assert!(!gate_returns_before_arm(late_gate), "a late gate fails");
    let fake_return = "fn start_file_learning(&mut self) {\n    if !matches!(self.inputs.scope(), Scope::System) {\n        self.return_probe_flag = true;\n    }\n    \
         self.file_learner = Some(learner);\n}\n";
    assert!(
        !gate_returns_before_arm(fake_return),
        "a `return` inside an identifier is not a return"
    );
}
