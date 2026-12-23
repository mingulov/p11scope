//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Refuses a second lookup by name of one BPF map.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

fn production_sources(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) {
    for entry in std::fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("source entry").path();
        let name = path
            .strip_prefix(root)
            .expect("under the root")
            .to_string_lossy()
            .into_owned();
        let test_code = ["test", "privileged", "fixture"]
            .iter()
            .any(|mark| name.contains(mark));
        if test_code {
            continue;
        }
        if path.is_dir() {
            production_sources(root, &path, out);
        } else if name.ends_with(".rs") {
            out.push((name, std::fs::read_to_string(&path).expect("source file")));
        }
    }
}

/// Map names that `text` looks up by name: the literal argument of a
/// `.map`, `.map_mut` or `.take_map` call, and a `NAME` constant that is
/// passed to one.
fn looked_up(text: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut openers = vec![".map(", ".map_mut(", ".take_map("];
    if [".map(NAME)", ".map_mut(NAME)", ".take_map(NAME)"]
        .iter()
        .any(|call| text.contains(call))
    {
        openers.push("const NAME: &str =");
    }
    for opener in openers {
        for (at, _) in text.match_indices(opener) {
            let rest = text[at + opener.len()..].trim_start();
            if let Some(name) = rest.strip_prefix('"').and_then(|r| r.split('"').next()) {
                names.insert(name.to_string());
            }
        }
    }
    names
}

#[test]
fn every_map_is_looked_up_by_name_in_one_file() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut sources = Vec::new();
    production_sources(root, &root.join("src"), &mut sources);
    let mut users = BTreeMap::<String, BTreeSet<String>>::new();
    for (file, text) in &sources {
        for name in looked_up(text) {
            users.entry(name).or_default().insert(file.clone());
        }
    }
    for owned in ["CONFIG", "START", "PID_FILTER", "EVENTS", "scope_bitmap"] {
        let owner = users.get(owned).expect("the owned name is seen");
        assert!(
            owner.iter().all(|file| file.starts_with("src/bpf_maps/")),
            "{owned}: {owner:?}"
        );
    }
    users.retain(|_, files| files.len() > 1);
    assert!(
        users.is_empty(),
        "looked up in more than one file: {users:?}"
    );
}

#[test]
fn a_second_lookup_is_seen() {
    let calls = "e.map(\"A\"); e.map_mut(\n    \"B\"); e.take_map(\"C\"); freeze_map(\"X\", m);";
    assert_eq!(looked_up(calls), ["A", "B", "C"].map(String::from).into());
    let named = "const NAME: &str = \"D\"; e.map(NAME);";
    assert_eq!(looked_up(named), ["D"].map(String::from).into());
}
