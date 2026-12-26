//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Private native linkage only: no kernel load or journal-root acceptance.

use std::{
    collections::BTreeSet, ffi::OsStr, fs, os::unix::fs::PermissionsExt, path::Path,
    process::Command,
};

#[path = "support/coverage.rs"]
mod coverage;
// The build's own reading of a switch; the reading half of it is build-only.
#[allow(dead_code)]
#[path = "../build_support/switches.rs"]
mod switches;

use coverage::RetainCoverageProfile as _;

/// Every child spawn in this binary holds this lock, and the preflight
/// harnesses hold it while writing their stub tools. A fork in a sibling
/// test thread can otherwise inherit a stub's still-open write descriptor,
/// and exec'ing that stub then fails with ETXTBSY ("Text file busy").
static SPAWN: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn spawn_lock() -> std::sync::MutexGuard<'static, ()> {
    SPAWN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

const OUTPUT: &str = "journal-proof-v1/p11scope-ebpf-journal-proof-v1";
const PRODUCERS: [&str; 7] = [
    "p11_journal_begin",
    "p11_journal_returning",
    "p11_journal_settle_prepare",
    "p11_journal_settle_finish",
    "p11_owner_start_remove_reason",
    "p11_instance_exec_birth",
    "p11_instance_scope_gap",
];

fn selected() -> bool {
    match option_env!("P11SCOPE_JOURNAL_PROOF_ENABLED") {
        Some("0") => false,
        Some("1") => true,
        other => panic!("private journal build-selection interface unavailable: {other:?}"),
    }
}

fn requested(name: &str, value: Option<&str>) -> Option<bool> {
    switches::parse(name, value.map(OsStr::new), false)
}

/// Independent build-selection expectations from the switch requests and
/// the build inputs, never from the build's own output.
fn small_build_requested() -> bool {
    [
        ("P11SCOPE_SMALL_RING", option_env!("P11SCOPE_SMALL_RING")),
        (
            "P11SCOPE_SMALL_STATE_MAPS",
            option_env!("P11SCOPE_SMALL_STATE_MAPS"),
        ),
        (
            "P11SCOPE_SMALL_DISCOVERY_RING",
            option_env!("P11SCOPE_SMALL_DISCOVERY_RING"),
        ),
    ]
    .into_iter()
    .any(|(name, value)| switches::parse(name, value.map(OsStr::new), true) == Some(true))
}

fn expected_journal_selected() -> bool {
    let carriable = !cfg!(feature = "unsafe-unvalidated-metadata")
        && !small_build_requested()
        && option_env!("P11SCOPE_JOURNAL_PROOF") != Some("1")
        && option_env!("P11SCOPE_COUNTER_ARTIFACTS") != Some("1");
    requested("P11SCOPE_JOURNAL", option_env!("P11SCOPE_JOURNAL")).unwrap_or(carriable)
}

fn expected_marker_enabled() -> bool {
    requested(
        "P11SCOPE_BIRTH_MARKER",
        option_env!("P11SCOPE_BIRTH_MARKER"),
    )
    .unwrap_or_else(expected_journal_selected)
}

#[test]
fn journal_proof_output_matches_this_build_selection() {
    let requested = option_env!("P11SCOPE_JOURNAL_PROOF") == Some("1");
    let path = Path::new(env!("OUT_DIR")).join(OUTPUT);
    if requested {
        assert!(
            path.is_file(),
            "requested private journal ELF is absent: build-selection interface gap: {}",
            path.display()
        );
    }
    assert_eq!(selected(), requested);
    assert_eq!(
        option_env!("P11SCOPE_JOURNAL_PROOF_OUTPUTS"),
        Some(if requested { "journal-proof-v1" } else { "" })
    );
    let marker_expected = expected_marker_enabled();
    assert_eq!(
        env!("P11SCOPE_BIRTH_MARKER_ENABLED"),
        if marker_expected { "1" } else { "0" },
        "birth-marker build selection must track the request and the build inputs"
    );
    if requested {
        assert!(
            fs::read(path).unwrap().as_slice() != p11scope::EBPF_OBJECT,
            "private journal ELF aliases ordinary Detailed bytes"
        );
    }
}

/// Write an executable stub that a test will later exec: stage the bytes to
/// a never-executed sibling, then copy them into place through a waited-for
/// `cp` child, never in-process. An in-process write holds the destination
/// open for writing, and a concurrent fork from another test thread inherits
/// that fd — if the fork-child has not exec'd yet when the test execs the
/// stub, the exec fails with ETXTBSY. The staging file is never executed and
/// carries no mode bit; the waited `cp` owns the stub's write fd privately,
/// so no in-process fork can inherit it, and the wait proves the fd is closed
/// before any exec of the stub. `chmod` stays in-process: it opens no fd.
fn write_executable_stub_via_waited_child(path: &Path, content: &[u8], mode: u32) {
    let mut staging = path.as_os_str().to_owned();
    staging.push(".src");
    let staging = std::path::PathBuf::from(staging);
    fs::write(&staging, content).expect("write executable-stub staging file");
    let status = Command::new("cp")
        .arg(&staging)
        .arg(path)
        .status()
        .expect("copy executable stub through a waited child");
    assert!(
        status.success(),
        "cp {} {}: {status}",
        staging.display(),
        path.display()
    );
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("make stub executable");
    fs::remove_file(&staging).expect("remove executable-stub staging file");
}

fn preflight(
    value: Option<&OsStr>,
    settings: &[(&str, &str)],
) -> (std::process::Output, bool, Vec<String>) {
    let _spawn = spawn_lock();
    let root = tempfile::tempdir().unwrap();
    let out = root.path().join("out");
    let tools = root.path().join("tools");
    fs::create_dir(&out).unwrap();
    fs::create_dir(&tools).unwrap();
    fs::write(out.join("preserved"), b"keep").unwrap();
    let trace = root.path().join("compiler-reached");
    for name in ["rustc", "cargo", "clang-18"] {
        write_executable_stub_via_waited_child(
            &tools.join(name),
            b"#!/bin/sh\nprintf '%s\\n' reached > \"$P11_JOURNAL_TEST_TRACE\"\nexit 97\n",
            0o755,
        );
    }
    let mut command = Command::new(env!("P11SCOPE_JOURNAL_PROOF_BUILD_SCRIPT"));
    command
        .env_clear_keep_coverage()
        .env("PATH", &tools)
        .env("RUSTC", tools.join("rustc"))
        .env("CARGO_MANIFEST_DIR", env!("CARGO_MANIFEST_DIR"))
        .env("CARGO_CFG_TARGET_ENDIAN", "little")
        .env("OUT_DIR", &out)
        .env("P11_JOURNAL_TEST_TRACE", &trace);
    if let Some(value) = value {
        command.env("P11SCOPE_JOURNAL_PROOF", value);
    }
    for (key, value) in settings {
        command.env(key, value);
    }
    let output = command.output().unwrap();
    assert!(
        !output.status.success(),
        "the compiler tripwire always stops valid preflight"
    );
    assert_eq!(fs::read(out.join("preserved")).unwrap(), b"keep");
    let mut entries: Vec<_> = fs::read_dir(&out)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    entries.sort();
    (output, trace.exists(), entries)
}

/// A misspelt switch must never give an ordinary build that passes for the
/// one asked for.
#[test]
fn an_unknown_word_in_any_switch_stops_the_build_before_any_tool() {
    for name in [
        "P11SCOPE_SMALL_RING",
        "P11SCOPE_SMALL_STATE_MAPS",
        "P11SCOPE_SMALL_DISCOVERY_RING",
        "P11SCOPE_COUNTER_ARTIFACTS",
        "P11SCOPE_COUNTER_OBJECTS",
        "P11SCOPE_JOURNAL_PROOF",
        "P11SCOPE_JOURNAL",
        "P11SCOPE_BIRTH_MARKER",
        "P11SCOPE_LOADER_GATE",
    ] {
        let (output, reached, entries) = preflight(None, &[(name, "yes")]);
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(&format!("{name} must be unset")),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!reached, "{name}=yes reached a compiler");
        assert_eq!(entries, ["preserved"]);
    }
}

#[test]
fn journal_proof_switch_refuses_before_tools_or_outputs() {
    use std::os::unix::ffi::OsStringExt;
    let mut values: Vec<_> = ["", "2", "true", "false", "01", "-1", "1 ", " 1", "\n1"]
        .into_iter()
        .map(std::ffi::OsString::from)
        .collect();
    values.push(std::ffi::OsString::from_vec(vec![0xff]));
    for value in values {
        let (output, reached, entries) = preflight(Some(&value), &[]);
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("P11SCOPE_JOURNAL_PROOF must be unset, 0 or 1"),
            "{value:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!reached, "invalid request reached a compiler");
        assert_eq!(entries, ["preserved"]);
    }
    for setting in [
        ("CARGO_FEATURE_STUB_OBJECT_ATTRIBUTES", "1"),
        ("CARGO_FEATURE_UNSAFE_UNVALIDATED_METADATA", "1"),
        ("CARGO_FEATURE_WIDE_DETAILED_2112", "1"),
        ("P11SCOPE_SMALL_RING", "1"),
        ("P11SCOPE_SMALL_RING", "true"),
        ("P11SCOPE_SMALL_STATE_MAPS", "1"),
        ("P11SCOPE_SMALL_STATE_MAPS", "true"),
        ("P11SCOPE_SMALL_DISCOVERY_RING", "1"),
        ("P11SCOPE_SMALL_DISCOVERY_RING", "true"),
        ("P11SCOPE_COUNTER_ARTIFACTS", "1"),
    ] {
        let (output, reached, entries) = preflight(Some(OsStr::new("1")), &[setting]);
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("private journal proof"),
            "{setting:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!reached, "{setting:?} reached a compiler");
        assert_eq!(entries, ["preserved"]);
    }
}

#[test]
fn journal_proof_permits_existing_independent_counter_selection() {
    for value in [None, Some(OsStr::new("0")), Some(OsStr::new("1"))] {
        for counter in [None, Some("0"), Some("1")] {
            let settings: Vec<_> = counter
                .map(|value| ("P11SCOPE_COUNTER_OBJECTS", value))
                .into_iter()
                .collect();
            let (output, reached, entries) = preflight(value, &settings);
            assert!(
                reached,
                "valid journal/counter preflight refused: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains(&format!(
                "cargo:rustc-env=P11SCOPE_JOURNAL_PROOF_COUNTER_OBJECTS={}\n",
                u8::from(counter != Some("0"))
            )));
            assert_eq!(entries, ["preserved"]);
        }
    }
}

#[test]
fn journal_proof_private_elf_retains_real_producer_and_loss_dependencies() {
    if !selected() {
        assert_eq!(option_env!("P11SCOPE_JOURNAL_PROOF_OUTPUTS"), Some(""));
        return; // The opt-in configuration supplies the actual linkage positive.
    }
    let path = Path::new(env!("OUT_DIR")).join(OUTPUT);
    let bytes = fs::read(&path).unwrap();
    let object = aya_obj::Object::parse(&bytes).unwrap();
    let ordinary = aya_obj::Object::parse(p11scope::EBPF_OBJECT).unwrap();
    let mut expected_programs: BTreeSet<_> = ordinary.programs.keys().map(String::as_str).collect();
    assert!(expected_programs.remove("p11_entry"));
    assert!(expected_programs.remove("p11_return"));
    expected_programs.extend(["p11_entry_journal", "p11_return_journal"]);
    // v0.8.0 keymeta Task 2: the proof object is never stubbed, so it
    // always carries the length pair (spec section 8.5).
    expected_programs.extend(["p11_entry_journal_length", "p11_return_journal_length"]);
    assert_eq!(
        object
            .programs
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        expected_programs
    );
    let mut expected_maps: BTreeSet<_> = ordinary.maps.keys().map(String::as_str).collect();
    expected_maps.extend([
        "JOURNAL_START",
        "JOURNAL_CTL",
        "JOURNAL_MARKER_CTL",
        "JOURNAL_CLASSES",
        // v0.8.0 keymeta Task 2: the length stash (spec section 8.2).
        "EVIDENCE_START",
    ]);
    assert_eq!(
        object
            .maps
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        expected_maps,
        "private map inventory must be ordinary Detailed plus the five journal maps"
    );
    for (name, baseline) in &ordinary.maps {
        let map = &object.maps[name];
        let shape = |map: &aya_obj::Map| {
            (
                map.map_type(),
                map.key_size(),
                map.value_size(),
                map.max_entries(),
                map.map_flags(),
            )
        };
        assert_eq!(
            shape(map),
            shape(baseline),
            "existing private map shape: {name}"
        );
    }
    let functions: BTreeSet<_> = object
        .functions
        .values()
        .map(|function| function.name.as_str())
        .collect();
    for name in PRODUCERS {
        assert!(functions.contains(name), "missing real native {name}");
    }
    // The marker publish body ships in this object, inlined into the
    // `p11_instance_exec_birth` producer root; it has no standalone body.
    assert!(
        !functions.contains("p11_journal_marker_publish"),
        "marker publish must stay inlined into p11_instance_exec_birth"
    );
    for forbidden in [
        "p11_journal_combined_entry",
        "p11_journal_combined_return",
        "p11_journal_combined_remove",
    ] {
        assert!(
            !functions.contains(forbidden),
            "unexpected private ELF body {forbidden}"
        );
    }
    let _spawn = spawn_lock();
    let undefined = Command::new("llvm-nm")
        .arg("--undefined-only")
        .arg(&path)
        .output()
        .unwrap();
    assert!(undefined.status.success());
    assert!(
        undefined.stdout.is_empty(),
        "unresolved native dependencies: {}",
        String::from_utf8_lossy(&undefined.stdout)
    );
    for (name, shape) in [
        ("JOURNAL_START", (1, 16, 24, 16_384, 0)),
        ("JOURNAL_CTL", (2, 4, 24, 1, 0)),
        ("JOURNAL_MARKER_CTL", (2, 4, 16, 1, 0)),
        ("JOURNAL_CLASSES", (2, 4, 4, 105, 128)),
        ("THREAD_OWNER", (29, 4, 560, 0, 1)),
        ("START", (1, 16, 288, 16_384, 0)),
        ("OBJECT_START", (1, 16, 432, 16_384, 0)),
        ("INSTANCE_START", (9, 16, 24, 16_384, 0)),
        ("DESCRIPTORS", (2, 4, 18, 105, 128)),
        ("EVENTS", (27, 0, 0, 32 * 1024 * 1024, 0)),
        ("EVIDENCE", (6, 4, 8, 13, 0)),
    ] {
        let map = object
            .maps
            .get(name)
            .unwrap_or_else(|| panic!("missing dependency {name}"));
        assert_eq!(
            (
                map.map_type(),
                map.key_size(),
                map.value_size(),
                map.max_entries(),
                map.map_flags()
            ),
            shape,
            "{name}"
        );
    }
    // Still under the `_spawn` guard taken before `llvm-nm` above.
    let abi = Command::new("python3")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "-I",
            "-c",
            r#"
from pathlib import Path
import sys
sys.path.insert(0, str(Path('scripts').resolve()))
from _loader import load_path
reader = load_path(Path('scripts/check-bpf-map-defs.py'), 'journal_link_btf')
elf = reader.Elf(Path(sys.argv[1]).read_bytes())
btf = reader.Btf(elf.sections['.BTF'][1])
expected = {
    'p11_journal_begin': (4, (('ptr', 16), ('ptr', 16))),
    'p11_journal_returning': (4, (('ptr', 16), ('ptr', 24))),
    'p11_journal_settle_prepare': (4, (('ptr', 16), ('int', 4), ('ptr', 72))),
    'p11_journal_settle_finish': (4, (('ptr', 72), ('int', 4))),
    'p11_owner_start_remove_reason': (8, (('ptr', 16), ('int', 4), ('int', 4))),
    'p11_instance_exec_birth': (4, (('int', 4),)),
    'p11_instance_scope_gap': (4, ()),
}
for name, (result_size, arguments) in expected.items():
    functions = [node for node in btf.types[1:] if node[0] == 12 and node[1] == name]
    assert len(functions) == 1 and functions[0][3] == 1, name + ' global BTF function'
    proto = btf.types[functions[0][2]]
    assert proto[0] == 13 and proto[3] == len(arguments), name + ' argument count'
    assert result_size != 0, name + ' must declare a scalar BTF result for the verifier'
    result = btf.resolve(proto[2])
    assert result[0] == 1 and result[2] == result_size, name + ' scalar result'
    for ref, (kind, size) in zip(proto[5][1::2], arguments, strict=True):
        node = btf.resolve(ref)
        if kind == 'ptr':
            assert node[0] == 2, name + ' sized pointer argument'
            assert btf.resolve(node[2])[0] == 4 and btf.size(node[2]) == size, name + ' pointee'
        else:
            assert node[0] == 1 and node[2] == size, name + ' scalar argument'
print('seven actual native producer/loss BTF signatures verified')
"#,
        ])
        .arg(&path)
        .output()
        .expect("check actual linked native pointer ABIs");
    assert!(
        abi.status.success(),
        "{}{}",
        String::from_utf8_lossy(&abi.stdout),
        String::from_utf8_lossy(&abi.stderr)
    );
    let Some(flags) = option_env!("P11SCOPE_BPF_RUSTFLAGS_JOURNAL_PROOF") else {
        panic!("selected private journal proof has no flags receipt");
    };
    assert!(!flags.contains("--cfg=p11scope_birth_marker"));
}

#[test]
fn journal_proof_never_enters_ordinary_objects_or_loader_sources() {
    let mut bodies: Vec<&[u8]> = vec![
        p11scope::EBPF_OBJECT,
        p11scope::EBPF_INVENTORY_OBJECT,
        p11scope::EBPF_INVENTORY_CALLERS_OBJECT,
    ];
    for bytes in [
        p11scope::EBPF_COUNTER_COUNTS_OBJECT,
        p11scope::EBPF_COUNTER_TIMESTAMPS_OBJECT,
        p11scope::EBPF_COUNTER_LATENCY_OBJECT,
    ] {
        if !bytes.is_empty() {
            bodies.push(bytes);
        }
    }
    // bodies[0] is the Detailed object (EBPF_OBJECT); the rest are the
    // inventory and counter objects. A marker-enabled build links the
    // JOURNAL_MARKER_CTL admission row into Detailed alone.
    let marker = env!("P11SCOPE_BIRTH_MARKER_ENABLED") == "1";
    for (index, bytes) in bodies.iter().enumerate() {
        let object = aya_obj::Object::parse(bytes).unwrap();
        for name in ["p11_entry_journal", "p11_return_journal"] {
            assert!(
                !object.programs.contains_key(name),
                "ordinary object selected {name}"
            );
        }
        for name in ["JOURNAL_START", "JOURNAL_CTL", "JOURNAL_CLASSES"] {
            assert!(!object.maps.contains_key(name));
        }
        if marker && index == 0 {
            assert!(
                object.maps.contains_key("JOURNAL_MARKER_CTL"),
                "marker-enabled Detailed object lost JOURNAL_MARKER_CTL"
            );
        } else {
            assert!(!object.maps.contains_key("JOURNAL_MARKER_CTL"));
        }
        let gap = object
            .functions
            .values()
            .any(|function| function.name == "p11_instance_scope_gap");
        if marker && index == 0 {
            assert!(
                gap,
                "marker-enabled Detailed object lost p11_instance_scope_gap"
            );
        } else {
            assert!(!gap, "ordinary object selected p11_instance_scope_gap");
        }
        let birth = object
            .functions
            .values()
            .any(|function| function.name == "p11_instance_exec_birth");
        if marker && index == 0 {
            assert!(
                birth,
                "marker-enabled Detailed object lost p11_instance_exec_birth"
            );
        } else {
            assert!(!birth, "ordinary object selected p11_instance_exec_birth");
        }
        assert!(!object.functions.values().any(|function| {
            function.name != "p11_instance_scope_gap"
                && function.name != "p11_instance_exec_birth"
                && PRODUCERS.contains(&function.name.as_str())
        }));
    }
    let mut pending = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
    while let Some(path) = pending.pop() {
        for entry in fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let source = fs::read_to_string(&path).unwrap();
                assert!(
                    !source.contains("p11scope-ebpf-journal-proof-v1"),
                    "{} embeds private ELF",
                    path.display()
                );
                assert!(
                    !source.contains("P11SCOPE_JOURNAL_PROOF"),
                    "{} selects private proof",
                    path.display()
                );
            }
        }
    }
}

const JOURNAL_OUTPUT: &str = "journal-v1/p11scope-ebpf-journal-v1";

fn journal_selected() -> bool {
    match option_env!("P11SCOPE_JOURNAL_ENABLED") {
        Some("0") => false,
        Some("1") => true,
        other => panic!("production journal build-selection interface unavailable: {other:?}"),
    }
}

/// Production-switch preflight: the same tripwire discipline as the proof
/// switch, generalized over the switch name. The proof `preflight` above
/// stays frozen; this helper serves only the production selection tests.
fn preflight_switch(
    switch: &str,
    value: Option<&OsStr>,
    settings: &[(&str, &str)],
) -> (std::process::Output, bool, Vec<String>) {
    let _spawn = spawn_lock();
    let root = tempfile::tempdir().unwrap();
    let out = root.path().join("out");
    let tools = root.path().join("tools");
    fs::create_dir(&out).unwrap();
    fs::create_dir(&tools).unwrap();
    fs::write(out.join("preserved"), b"keep").unwrap();
    let trace = root.path().join("compiler-reached");
    for name in ["rustc", "cargo", "clang-18"] {
        write_executable_stub_via_waited_child(
            &tools.join(name),
            b"#!/bin/sh\nprintf '%s\\n' reached > \"$P11_JOURNAL_TEST_TRACE\"\nexit 97\n",
            0o755,
        );
    }
    let mut command = Command::new(env!("P11SCOPE_JOURNAL_PROOF_BUILD_SCRIPT"));
    command
        .env_clear_keep_coverage()
        .env("PATH", &tools)
        .env("RUSTC", tools.join("rustc"))
        .env("CARGO_MANIFEST_DIR", env!("CARGO_MANIFEST_DIR"))
        .env("CARGO_CFG_TARGET_ENDIAN", "little")
        .env("OUT_DIR", &out)
        .env("P11_JOURNAL_TEST_TRACE", &trace);
    if let Some(value) = value {
        command.env(switch, value);
    }
    for (key, value) in settings {
        command.env(key, value);
    }
    let output = command.output().unwrap();
    assert!(
        !output.status.success(),
        "the compiler tripwire always stops valid preflight"
    );
    assert_eq!(fs::read(out.join("preserved")).unwrap(), b"keep");
    let mut entries: Vec<_> = fs::read_dir(&out)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    entries.sort();
    (output, trace.exists(), entries)
}

#[test]
fn journal_switch_refuses_before_tools_or_outputs() {
    use std::os::unix::ffi::OsStringExt;
    let mut values: Vec<_> = ["", "2", "true", "false", "01", "-1", "1 ", " 1", "\n1"]
        .into_iter()
        .map(std::ffi::OsString::from)
        .collect();
    values.push(std::ffi::OsString::from_vec(vec![0xff]));
    for value in values {
        let (output, reached, entries) = preflight_switch("P11SCOPE_JOURNAL", Some(&value), &[]);
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("P11SCOPE_JOURNAL must be unset, 0 or 1"),
            "{value:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!reached, "invalid request reached a compiler");
        assert_eq!(entries, ["preserved"]);
    }
    for setting in [
        ("CARGO_FEATURE_UNSAFE_UNVALIDATED_METADATA", "1"),
        ("P11SCOPE_SMALL_RING", "1"),
        ("P11SCOPE_SMALL_RING", "true"),
        ("P11SCOPE_SMALL_STATE_MAPS", "1"),
        ("P11SCOPE_SMALL_STATE_MAPS", "true"),
        ("P11SCOPE_SMALL_DISCOVERY_RING", "1"),
        ("P11SCOPE_SMALL_DISCOVERY_RING", "true"),
        ("P11SCOPE_COUNTER_ARTIFACTS", "1"),
    ] {
        let (output, reached, entries) =
            preflight_switch("P11SCOPE_JOURNAL", Some(OsStr::new("1")), &[setting]);
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("production journal"),
            "{setting:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!reached, "{setting:?} reached a compiler");
        assert_eq!(entries, ["preserved"]);
    }
}

#[test]
fn birth_marker_switch_refuses_before_tools_or_outputs() {
    use std::os::unix::ffi::OsStringExt;
    let mut values: Vec<_> = ["", "2", "true", "false", "01", "-1", "1 ", " 1", "\n1"]
        .into_iter()
        .map(std::ffi::OsString::from)
        .collect();
    values.push(std::ffi::OsString::from_vec(vec![0xff]));
    for value in values {
        let (output, reached, entries) =
            preflight_switch("P11SCOPE_BIRTH_MARKER", Some(&value), &[]);
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("P11SCOPE_BIRTH_MARKER must be unset, 0 or 1"),
            "{value:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!reached, "invalid request reached a compiler");
        assert_eq!(entries, ["preserved"]);
    }
    for value in [None, Some(OsStr::new("0")), Some(OsStr::new("1"))] {
        let (output, reached, _) = preflight_switch("P11SCOPE_BIRTH_MARKER", value, &[]);
        assert!(
            reached,
            "{value:?} must reach the compiler tripwire without a marker refusal"
        );
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("P11SCOPE_BIRTH_MARKER"),
            "{value:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn journal_permits_existing_independent_counter_selection() {
    for value in [None, Some(OsStr::new("0")), Some(OsStr::new("1"))] {
        for counter in [None, Some("0"), Some("1")] {
            let settings: Vec<_> = counter
                .map(|value| ("P11SCOPE_COUNTER_OBJECTS", value))
                .into_iter()
                .collect();
            let (output, reached, entries) = preflight_switch("P11SCOPE_JOURNAL", value, &settings);
            assert!(
                reached,
                "valid journal/counter preflight refused: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(entries, ["preserved"]);
        }
    }
}

/// Default-on tri-state: unset selects exactly the builds that can carry
/// the production journal (FULL and wide release capacities, no
/// SMALL/unsafe, no private proof or counter-artifact configuration);
/// incompatible builds omit silently. Explicit `=1` keeps today's
/// refusal; `=0` is off. An unset marker follows the journal decision;
/// `=1` keeps today's meaning on any Detailed build. Both selections
/// stay observable in the preflight stdout before the compiler tripwire.
#[test]
fn journal_unset_selects_exactly_carriable_builds() {
    fn selection_of(output: &std::process::Output, key: &str) -> String {
        let stdout = String::from_utf8_lossy(&output.stdout);
        stdout
            .lines()
            .find_map(|line| line.strip_prefix(&format!("cargo:rustc-env={key}=")))
            .unwrap_or_else(|| {
                panic!("{key} selection is not observable before the compiler tripwire:\n{stdout}")
            })
            .to_string()
    }
    // Unset in FULL: journal on, marker follows on.
    let (output, reached, entries) = preflight_switch("P11SCOPE_JOURNAL", None, &[]);
    assert!(
        reached,
        "unset FULL preflight refused: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(entries, ["preserved"]);
    assert_eq!(selection_of(&output, "P11SCOPE_JOURNAL_ENABLED"), "1");
    assert_eq!(selection_of(&output, "P11SCOPE_BIRTH_MARKER_ENABLED"), "1");
    // Unset with SMALL, unsafe or a private proof/counter
    // configuration: omitted silently, never refused. Unset with WIDE
    // selects: the wide release build carries the wide journal object.
    for setting in [
        ("P11SCOPE_SMALL_RING", "1"),
        ("P11SCOPE_SMALL_STATE_MAPS", "1"),
        ("P11SCOPE_SMALL_DISCOVERY_RING", "1"),
        ("CARGO_FEATURE_UNSAFE_UNVALIDATED_METADATA", "1"),
        ("P11SCOPE_COUNTER_ARTIFACTS", "1"),
        ("P11SCOPE_JOURNAL_PROOF", "1"),
    ] {
        let (output, reached, entries) = preflight_switch("P11SCOPE_JOURNAL", None, &[setting]);
        assert!(
            reached,
            "{setting:?} must omit silently, not refuse: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(entries, ["preserved"]);
        assert_eq!(
            selection_of(&output, "P11SCOPE_JOURNAL_ENABLED"),
            "0",
            "{setting:?}"
        );
        assert_eq!(
            selection_of(&output, "P11SCOPE_BIRTH_MARKER_ENABLED"),
            "0",
            "{setting:?}"
        );
    }
    // Unset and explicit =1 with P0: selected with attribute capture
    // stubbed, like the P0 Detailed object.
    for value in [None, Some(OsStr::new("1"))] {
        let (output, reached, _) = preflight_switch(
            "P11SCOPE_JOURNAL",
            value,
            &[("CARGO_FEATURE_STUB_OBJECT_ATTRIBUTES", "1")],
        );
        assert!(
            reached,
            "{value:?} P0 preflight refused: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(selection_of(&output, "P11SCOPE_JOURNAL_ENABLED"), "1");
        assert_eq!(selection_of(&output, "P11SCOPE_BIRTH_MARKER_ENABLED"), "1");
    }
    // Unset and explicit =1 with WIDE select the wide journal object.
    for value in [None, Some(OsStr::new("1"))] {
        let (output, reached, entries) = preflight_switch(
            "P11SCOPE_JOURNAL",
            value,
            &[("CARGO_FEATURE_WIDE_DETAILED_2112", "1")],
        );
        assert!(
            reached,
            "{value:?} WIDE preflight refused: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(entries, ["preserved"]);
        assert_eq!(selection_of(&output, "P11SCOPE_JOURNAL_ENABLED"), "1");
        assert_eq!(selection_of(&output, "P11SCOPE_BIRTH_MARKER_ENABLED"), "1");
    }
    // Explicit =0 is off in every build.
    for settings in [Vec::new(), vec![("CARGO_FEATURE_WIDE_DETAILED_2112", "1")]] {
        let (output, reached, _) =
            preflight_switch("P11SCOPE_JOURNAL", Some(OsStr::new("0")), &settings);
        assert!(
            reached,
            "=0 must never refuse: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(selection_of(&output, "P11SCOPE_JOURNAL_ENABLED"), "0");
        assert_eq!(selection_of(&output, "P11SCOPE_BIRTH_MARKER_ENABLED"), "0");
    }
    // An unset marker follows an explicit journal decision ...
    let (output, reached, _) = preflight_switch("P11SCOPE_JOURNAL", Some(OsStr::new("1")), &[]);
    assert!(
        reached,
        "=1 FULL preflight refused: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(selection_of(&output, "P11SCOPE_JOURNAL_ENABLED"), "1");
    assert_eq!(selection_of(&output, "P11SCOPE_BIRTH_MARKER_ENABLED"), "1");
    // ... and =1 keeps today's meaning on a journal build.
    let (output, reached, _) = preflight_switch(
        "P11SCOPE_BIRTH_MARKER",
        Some(OsStr::new("1")),
        &[("CARGO_FEATURE_WIDE_DETAILED_2112", "1")],
    );
    assert!(
        reached,
        "marker =1 keeps today's meaning on WIDE: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(selection_of(&output, "P11SCOPE_JOURNAL_ENABLED"), "1");
    assert_eq!(selection_of(&output, "P11SCOPE_BIRTH_MARKER_ENABLED"), "1");
    // Marker =0 is off even when the journal is on.
    let (output, reached, _) =
        preflight_switch("P11SCOPE_BIRTH_MARKER", Some(OsStr::new("0")), &[]);
    assert!(
        reached,
        "marker =0 FULL preflight refused: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(selection_of(&output, "P11SCOPE_JOURNAL_ENABLED"), "1");
    assert_eq!(selection_of(&output, "P11SCOPE_BIRTH_MARKER_ENABLED"), "0");
}

#[test]
fn journal_output_matches_this_build_selection() {
    let expected = expected_journal_selected();
    let path = Path::new(env!("OUT_DIR")).join(JOURNAL_OUTPUT);
    if expected {
        assert!(
            path.is_file(),
            "requested production journal ELF is absent: build-selection interface gap: {}",
            path.display()
        );
        assert!(
            fs::read(&path).unwrap().as_slice() != p11scope::EBPF_OBJECT,
            "production journal ELF aliases ordinary Detailed bytes"
        );
    }
    assert_eq!(journal_selected(), expected);
    assert_eq!(
        option_env!("P11SCOPE_JOURNAL_OUTPUTS"),
        Some(if expected { "journal-v1" } else { "" })
    );
}

#[test]
fn journal_production_elf_replaces_pair_and_retains_shapes() {
    if !journal_selected() {
        assert_eq!(option_env!("P11SCOPE_JOURNAL_OUTPUTS"), Some(""));
        return; // The opt-in configuration supplies the actual production positive.
    }
    let path = Path::new(env!("OUT_DIR")).join(JOURNAL_OUTPUT);
    let bytes = fs::read(&path).unwrap();
    let object = aya_obj::Object::parse(&bytes).unwrap();
    let ordinary = aya_obj::Object::parse(p11scope::EBPF_OBJECT).unwrap();
    let mut expected_programs: BTreeSet<_> = ordinary.programs.keys().map(String::as_str).collect();
    assert!(expected_programs.remove("p11_entry"));
    assert!(expected_programs.remove("p11_return"));
    expected_programs.extend(["p11_entry_journal", "p11_return_journal"]);
    // v0.8.0 keymeta Task 2: FULL carries the length pair (spec section
    // 8.5); the P0 flavor omits it.
    if !cfg!(feature = "stub-object-attributes") {
        expected_programs.extend(["p11_entry_journal_length", "p11_return_journal_length"]);
    }
    assert_eq!(
        object
            .programs
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        expected_programs
    );
    let mut expected_maps: BTreeSet<_> = ordinary.maps.keys().map(String::as_str).collect();
    expected_maps.extend([
        "JOURNAL_START",
        "JOURNAL_CTL",
        "JOURNAL_MARKER_CTL",
        "JOURNAL_CLASSES",
        // v0.8.0 keymeta Task 2: the length stash rides every journal
        // flavor (spec section 8.2); the P0 flavor omits only the
        // length programs.
        "EVIDENCE_START",
    ]);
    assert_eq!(
        object
            .maps
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        expected_maps,
        "production map inventory must be ordinary Detailed plus the five journal maps"
    );
    for (name, baseline) in &ordinary.maps {
        let map = &object.maps[name];
        let shape = |map: &aya_obj::Map| {
            (
                map.map_type(),
                map.key_size(),
                map.value_size(),
                map.max_entries(),
                map.map_flags(),
            )
        };
        assert_eq!(
            shape(map),
            shape(baseline),
            "existing production map shape: {name}"
        );
    }
    let functions: BTreeSet<_> = object
        .functions
        .values()
        .map(|function| function.name.as_str())
        .collect();
    for name in PRODUCERS {
        assert!(functions.contains(name), "missing real native {name}");
    }
    // The marker publish body ships in this object, inlined into the
    // `p11_instance_exec_birth` producer root; it has no standalone body.
    assert!(
        !functions.contains("p11_journal_marker_publish"),
        "marker publish must stay inlined into p11_instance_exec_birth"
    );
    for forbidden in [
        "p11_journal_combined_entry",
        "p11_journal_combined_return",
        "p11_journal_combined_remove",
    ] {
        assert!(
            !functions.contains(forbidden),
            "unexpected production ELF body {forbidden}"
        );
    }
    let _spawn = spawn_lock();
    let undefined = Command::new("llvm-nm")
        .arg("--undefined-only")
        .arg(&path)
        .output()
        .unwrap();
    assert!(undefined.status.success());
    assert!(
        undefined.stdout.is_empty(),
        "unresolved native dependencies: {}",
        String::from_utf8_lossy(&undefined.stdout)
    );
    for (name, shape) in [
        ("JOURNAL_START", (1, 16, 24, 16_384, 0)),
        ("JOURNAL_CTL", (2, 4, 24, 1, 0)),
        ("JOURNAL_MARKER_CTL", (2, 4, 16, 1, 0)),
        ("JOURNAL_CLASSES", (2, 4, 4, 105, 128)),
        ("THREAD_OWNER", (29, 4, 560, 0, 1)),
        ("START", (1, 16, 288, 16_384, 0)),
        ("OBJECT_START", (1, 16, 432, 16_384, 0)),
        ("INSTANCE_START", (9, 16, 24, 16_384, 0)),
        ("DESCRIPTORS", (2, 4, 18, 105, 128)),
        ("EVENTS", (27, 0, 0, 32 * 1024 * 1024, 0)),
        ("EVIDENCE", (6, 4, 8, 13, 0)),
    ] {
        let map = object
            .maps
            .get(name)
            .unwrap_or_else(|| panic!("missing dependency {name}"));
        assert_eq!(
            (
                map.map_type(),
                map.key_size(),
                map.value_size(),
                map.max_entries(),
                map.map_flags()
            ),
            shape,
            "{name}"
        );
    }
    let Some(flags) = option_env!("P11SCOPE_BPF_RUSTFLAGS_JOURNAL") else {
        panic!("selected production journal has no flags receipt");
    };
    assert!(flags.contains("--cfg=p11scope_journal_roots"));
    assert!(!flags.contains("--cfg=p11scope_birth_marker"));
}

#[test]
fn journal_production_embedded_bytes_match_selection() {
    if !journal_selected() {
        assert_eq!(option_env!("P11SCOPE_JOURNAL_OUTPUTS"), Some(""));
        assert!(
            p11scope::EBPF_JOURNAL_OBJECT.is_empty(),
            "unselected production journal embeds bytes"
        );
        return;
    }
    let file = fs::read(Path::new(env!("OUT_DIR")).join(JOURNAL_OUTPUT)).unwrap();
    assert!(!p11scope::EBPF_JOURNAL_OBJECT.is_empty());
    assert_eq!(p11scope::EBPF_JOURNAL_OBJECT, file.as_slice());
}
