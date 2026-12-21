//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/test_support/split_sources.rs

use super::*;

#[cfg(test)]
pub(crate) fn item_inner_at(root: &std::path::Path, path: &str, item: &str) -> String {
    let parsed = spans::parse_item_path(item);
    let files = validate_child_graph_at(root, path)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"));
    let loaded: Vec<(String, String)> = files
        .iter()
        .map(|file| (file.clone(), read_explicit_file(root, file)))
        .collect();
    let borrowed: Vec<(&str, &str)> = loaded
        .iter()
        .map(|pair| (pair.0.as_str(), pair.1.as_str()))
        .collect();
    let (file, from, upto) = spans::one_item_inner_span(&borrowed, path, item, &parsed);
    loaded
        .iter()
        .find(|pair| pair.0 == file)
        .expect("winner loaded")
        .1[from..upto]
        .to_string()
}

#[cfg(test)]
pub(crate) fn item_sig_at(root: &std::path::Path, path: &str, item: &str) -> String {
    let parsed = spans::parse_item_path(item);
    let files = validate_child_graph_at(root, path)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"));
    let loaded: Vec<(String, String)> = files
        .iter()
        .map(|file| (file.clone(), read_explicit_file(root, file)))
        .collect();
    let borrowed: Vec<(&str, &str)> = loaded
        .iter()
        .map(|pair| (pair.0.as_str(), pair.1.as_str()))
        .collect();
    let (file, from, upto) = spans::one_item_sig_span(&borrowed, path, item, &parsed);
    loaded
        .iter()
        .find(|pair| pair.0 == file)
        .expect("winner loaded")
        .1[from..upto]
        .to_string()
}

#[cfg(test)]
pub(crate) fn item_index_at(root: &std::path::Path, path: &str, item: &str) -> usize {
    let parsed = spans::parse_item_path(item);
    let files = validate_child_graph_at(root, path)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"));
    let loaded: Vec<(String, String)> = files
        .iter()
        .map(|file| (file.clone(), read_explicit_file(root, file)))
        .collect();
    let borrowed: Vec<(&str, &str)> = loaded
        .iter()
        .map(|pair| (pair.0.as_str(), pair.1.as_str()))
        .collect();
    let (file, line, _, _) = spans::one_item_span(&borrowed, path, item, &parsed);
    let wanted = spans::match_key(&parsed);
    items_in_at(root, path)
        .iter()
        .position(|found| {
            found.file == file
                && found.line == line
                && found.name == wanted.0
                && (wanted.1.is_empty() || found.kind == wanted.1)
                && found.ty == wanted.2
        })
        .expect("split_sources: unique match enumerates")
}

#[cfg(test)]
pub(crate) fn items_in_at(root: &std::path::Path, path: &str) -> Vec<Item> {
    let files = declaration_order_files_at(root, path)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"));
    let mut out = Vec::new();
    for file in &files {
        let text = read_explicit_file(root, file);
        for raw in spans::items_in_file(file, &text) {
            out.push(Item {
                name: raw.name,
                kind: raw.kind.to_string(),
                ty: raw.ty,
                file: file.clone(),
                line: raw.line,
                body: text[raw.inner_from..raw.inner_upto].to_string(),
            });
        }
    }
    out
}

#[cfg(test)]
pub(crate) fn production_items_in_at(root: &std::path::Path, path: &str) -> Vec<Item> {
    let chunks = production_chunks_at(root, path)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"));
    let mut out = Vec::new();
    for chunk in &chunks {
        for raw in spans::production_items_in_text(&chunk.file, &chunk.text) {
            out.push(Item {
                name: raw.name,
                kind: raw.kind.to_string(),
                ty: raw.ty,
                file: chunk.file.clone(),
                line: raw.line,
                body: chunk.text[raw.inner_from..raw.inner_upto].to_string(),
            });
        }
    }
    out
}

#[cfg(test)]
pub(crate) fn production_ordered_at(root: &std::path::Path, path: &str) -> String {
    join_chunk_texts(
        &production_chunks_at(root, path)
            .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}")),
    )
}

/// Read one repo-relative file under an explicit root (fixture loader).
#[cfg(test)]
pub(crate) fn read_explicit_file(root: &std::path::Path, rel: &str) -> String {
    std::fs::read_to_string(root.join(rel))
        .unwrap_or_else(|error| panic!("split_sources: missing file {rel}: {error}"))
}
