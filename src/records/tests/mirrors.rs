//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/records/mod.rs

/// Live (bare, method-full-path) mirrors from a MIRRORS.toml
/// (strict mini-parse: anything unexpected fails loudly).
pub(super) fn read_mirror_sets(path: &std::path::Path) -> (Vec<String>, Vec<String>) {
    let toml = std::fs::read_to_string(path).expect("read mirrors");
    let mut bare = Vec::new();
    let mut methods = Vec::new();
    let mut item: Option<String> = None;
    let mut live = false;
    let mut flush = |item: &mut Option<String>, live: &mut bool| {
        if std::mem::replace(live, false) {
            if let Some(name) = item.take() {
                if name.contains("::") {
                    methods.push(name);
                } else {
                    bare.push(name);
                }
            }
        } else {
            item.take();
        }
    };
    for line in toml.lines() {
        let line = line.trim();
        if line == "[[mirrors]]" {
            flush(&mut item, &mut live);
        } else if let Some(value) = line.strip_prefix("item = ") {
            item = Some(value.trim().trim_matches('"').to_string());
        } else if let Some(value) = line.strip_prefix("live = ") {
            live = value.trim() == "true";
        } else if line.is_empty()
            || line.starts_with('#')
            || line.starts_with("old")
            || line.starts_with("state")
            || line.starts_with("schema")
            || line.starts_with("crate")
        {
            continue;
        } else {
            panic!("unexpected mirrors line: {line:?}");
        }
    }
    flush(&mut item, &mut live);
    (bare, methods)
}
