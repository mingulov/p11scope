//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! That clippy keeps refusing to open a BPF map past its owner.

use std::path::Path;

fn sources(directory: &Path, found: &mut Vec<(String, String)>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let text = std::fs::read_to_string(&path).unwrap();
            found.push((path.to_str().unwrap().to_owned(), text));
        }
    }
}

#[test]
fn only_the_two_ring_readers_may_reopen_a_map() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let refused = std::fs::read_to_string(root.join("clippy.toml")).unwrap();
    for method in [
        "MapData::from_fd",
        "MapData::from_id",
        "MapData::from_pin",
        "MapInfo::fd",
        "MapInfo::from_id",
        "MapInfo::from_pin",
        "Array::pin",
        "CgroupArray::pin",
        "HashMap::pin",
        "HashOfMaps::pin",
        "Map::pin",
        "MapData::pin",
        "PerCpuArray::pin",
        "PerCpuHashMap::pin",
        "ProgramArray::pin",
    ] {
        assert!(
            refused.contains(&format!("{{ path = \"aya::maps::{method}\",")),
            "{method}"
        );
    }

    let mut files = Vec::new();
    sources(&root.join("src"), &mut files);
    // An exception may cover the modules below its file as well.
    let excepted: Vec<_> = files
        .iter()
        .filter(|(_, text)| text.contains(concat!("allow(clippy::", "disallowed_methods")))
        .map(|(path, _)| path.strip_suffix(".rs").unwrap())
        .collect();
    let mut may_reopen: Vec<_> = files
        .iter()
        .filter(|(path, text)| {
            text.contains("aya::")
                && excepted.iter().any(|home| {
                    path.strip_prefix(home)
                        .is_some_and(|rest| rest == ".rs" || rest.starts_with('/'))
                })
        })
        .map(|(path, _)| path.strip_prefix(root.to_str().unwrap()).unwrap())
        // The crate root sets the refusal; its exception is for `test_support`.
        .filter(|path| *path != "/src/lib.rs")
        .collect();
    may_reopen.sort_unstable();
    assert_eq!(
        may_reopen,
        [
            "/src/attach/inventory/activation/info_drain.rs",
            "/src/bpf_maps/rings.rs"
        ]
    );
}
