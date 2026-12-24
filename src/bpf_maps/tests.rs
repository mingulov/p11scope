//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The second line behind the owners: outside `bpf_maps`, only the files
//! below may name an owned map or look a map up by a name in a variable,
//! and only to read it. `maps_mut` is refused everywhere.
//! The text of the sources is all this reads, so it sees a lookup only on a
//! receiver written `ebpf`, `ebpf()?`, `ebpf_mut()?` or `Ebpf::`, or any
//! `map_mut`/`take_map` call.

use std::path::Path;

const OWNED: [&str; 20] = [
    "CONFIG",
    "PID_FILTER",
    "PID_START_TICK",
    "START",
    "OBJECT_START",
    "SLOT_COUNT_ONLY",
    "COUNTERS",
    "EVIDENCE",
    "PRODUCED",
    "STATS",
    "USAGE",
    "DESCRIPTORS",
    "EVENTS",
    "DISCOVERY",
    "OWNER_CTL",
    "COOKIE_CTL",
    "INSTANCE_GEN",
    "JOURNAL_MARKER_CTL",
    "COUNTER_BANKS",
    "scope_bitmap",
];

/// The one program with a loaded object of its own; the owners are private
/// to the library, so it writes the maps itself.
const OWN_OBJECT: &str = "examples/abi-routing.rs";

/// The writable lookups by a name in a variable that the files below make.
/// None of these variables ever holds an owned map.
const VARIABLE_WRITES: [(&str, &str); 3] = [
    ("src/attach/inventory/activation/info_scrub_step.rs", "map"),
    ("src/attach/snapshot.rs", "TAIL_POLICY_MAP"),
    ("src/attach/snapshot.rs", "PAIR_POLICY_MAP"),
];

/// Files that size, freeze or validate maps from tables of names: they may
/// read any map, never write an owned one.
const TABLES: [&str; 18] = [
    "src/attach/counter_banks.rs",
    "src/attach/counter_banks/budgets.rs",
    "src/attach/counter_banks/io.rs",
    "src/attach/counter_banks/io/map_validation.rs",
    "src/attach/image_query/absence_maps.rs",
    "src/attach/inventory.rs",
    "src/attach/inventory/activation/info_scrub_step.rs",
    "src/attach/inventory/callers.rs",
    "src/attach/inventory/maps.rs",
    "src/attach/load.rs",
    "src/attach/load/identity_maps.rs",
    "src/attach/load/kernel_probes.rs",
    "src/attach/load/policy_maps.rs",
    "src/attach/member_stop.rs",
    "src/attach/selected_detailed.rs",
    "src/attach/session/preparation.rs",
    "src/attach/snapshot.rs",
    "src/attach/snapshot/publish.rs",
];

/// Test code, by its directory or its whole file name: a file that merely
/// has "test" inside its name is production.
fn test_code(path: &str) -> bool {
    let mut parts: Vec<&str> = path.split('/').collect();
    let stem = parts.pop().unwrap_or_default().trim_end_matches(".rs");
    let test_name = |name: &str| {
        name == "tests"
            || name.ends_with("_tests")
            || name.starts_with("privileged")
            || name.ends_with("fixture")
    };
    test_name(stem)
        || parts
            .iter()
            .any(|part| test_name(part) || *part == "test_support" || *part == "fixtures")
}

fn sources(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) {
    for entry in std::fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("source entry").path();
        let name = path
            .strip_prefix(root)
            .expect("under the root")
            .to_string_lossy()
            .into_owned();
        if path.is_dir() {
            sources(root, &path, out);
        } else if name.ends_with(".rs") && !test_code(&name) {
            out.push((name, std::fs::read_to_string(&path).expect("source file")));
        }
    }
}

/// `text` without its comment lines.
fn code_of(text: &str) -> String {
    text.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(|line| [line, "\n"])
        .collect()
}

/// The writable lookups in `text` that could reach an owned map: the name
/// is an owned one, or is not written there. Each comes as its argument.
fn writes(text: &str) -> Vec<String> {
    let code = code_of(text);
    let mut found = Vec::new();
    for method in ["map_mut", "take_map"] {
        for opener in [format!(".{method}("), format!("Ebpf::{method}(")] {
            for (at, _) in code.match_indices(&opener) {
                let argument = code[at + opener.len()..].trim_start();
                let literal = argument
                    .strip_prefix('"')
                    .and_then(|rest| rest.split_once('"'))
                    .filter(|_| !opener.starts_with("Ebpf::"));
                match literal {
                    Some((name, _)) if !OWNED.contains(&name) => {}
                    Some((name, _)) => found.push(format!("\"{name}\"")),
                    None => {
                        let end = argument.find(')').unwrap_or(argument.len());
                        found.push(argument[..end].trim().to_string());
                    }
                }
            }
        }
    }
    found
}

/// What `file` does that nothing allows it to.
fn refused(file: &str, text: &str) -> Vec<String> {
    let mut found = Vec::new();
    if code_of(text).contains("maps_mut(") {
        found.push("calls maps_mut".to_string());
    }
    if file.starts_with("src/bpf_maps/") || file == OWN_OBJECT {
        return found;
    }
    if !TABLES.contains(&file) {
        found.extend(findings(text));
        return found;
    }
    for argument in writes(text) {
        if !VARIABLE_WRITES.contains(&(file, argument.as_str())) {
            found.push(format!("writes through {argument}"));
        }
    }
    found
}

/// What `text` does that only an owner or a table file may do.
fn findings(text: &str) -> Vec<String> {
    let code = code_of(text);
    let mut found = Vec::new();
    for name in OWNED {
        if code.contains(&format!("\"{name}\"")) {
            found.push(format!("names {name}"));
        }
    }
    for method in ["map", "map_mut", "take_map"] {
        for (opener, any_receiver) in [
            (format!(".{method}("), method != "map"),
            (format!("Ebpf::{method}("), true),
        ] {
            for (at, _) in code.match_indices(&opener) {
                let receiver = code[..at].trim_end_matches(|c: char| c.is_whitespace() || c == '?');
                let loaded = ["ebpf", "ebpf()", "ebpf_mut()"]
                    .iter()
                    .any(|end| receiver.ends_with(end));
                let argument = code[at + opener.len()..].trim_start();
                let literal = argument.starts_with('"') && !opener.starts_with("Ebpf::");
                if (loaded || any_receiver) && !literal && !argument.starts_with('|') {
                    let shown: String = argument.chars().take(24).collect();
                    found.push(format!("looks up {opener}{shown}"));
                }
            }
        }
    }
    found
}

#[test]
fn only_owners_and_table_files_reach_an_owned_map() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    sources(root, &root.join("src"), &mut files);
    sources(root, &root.join("examples"), &mut files);
    let bad: Vec<_> = files
        .iter()
        .filter_map(|(file, text)| {
            let found = refused(file, text);
            (!found.is_empty()).then_some((file, found))
        })
        .collect();
    assert!(bad.is_empty(), "go through the owner in bpf_maps: {bad:#?}");
    let text_of = |listed: &str| {
        let found = files.iter().find(|(file, _)| file == listed);
        &found.unwrap_or_else(|| panic!("{listed} is gone")).1
    };
    for listed in TABLES.into_iter().chain([OWN_OBJECT]) {
        assert!(
            !findings(text_of(listed)).is_empty(),
            "{listed} no longer needs its place in the list"
        );
    }
    for (file, argument) in VARIABLE_WRITES {
        assert!(
            writes(text_of(file)).iter().any(|found| found == argument),
            "{file} no longer writes through {argument}"
        );
    }
}

#[test]
fn the_ways_around_an_owner_are_seen() {
    for text in [
        "let name = pick(); ebpf.map(name);",
        "const KEY: &str = other(); session.ebpf.map_mut(KEY);",
        "aya::Ebpf::map(e, \"CONFIG\");",
        "self.object.take_map(chosen);",
        "state.ebpf_mut()?\n    .map(name);",
        "let label = \"PID_FILTER\";",
    ] {
        assert!(!findings(text).is_empty(), "{text}");
    }
    for text in [
        "ebpf.map(\"MECH_SHAPE\"); values.iter().map(name); found.map(|x| x);",
        "// ebpf.map(name) and \"CONFIG\" in a comment",
    ] {
        assert_eq!(findings(text), Vec::<String>::new(), "{text}");
    }
    for text in [
        "ebpf.map_mut(\"CONFIG\")",
        "x.object\n    .take_map(\"DESCRIPTORS\")",
        "ebpf.map_mut(chosen)",
        "Ebpf::map_mut(e, \"MECH_SHAPE\")",
    ] {
        assert!(!refused("src/attach/load.rs", text).is_empty(), "{text}");
    }
    let read = "ebpf.map(\"CONFIG\"); ebpf.map(name); ebpf.map_mut(\"MECH_SHAPE\");";
    assert_eq!(refused("src/attach/load.rs", read), Vec::<String>::new());
    for file in ["src/attach/load.rs", "src/bpf_maps/config.rs", OWN_OBJECT] {
        assert!(!refused(file, "ebpf.maps_mut()").is_empty(), "{file}");
    }
    assert!(test_code("src/attach/tests/part_001.rs") && test_code("src/scope/inventory_tests.rs"));
    assert!(!test_code("src/latest_config.rs") && !test_code("src/attach/contest.rs"));
}
