//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A provider file for tests that write a manifest by hand. A hook goes only
//! where a function starts, so such a test takes its places from here.

use p11scope_manifest::identity::InspectedObject;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

/// Small functions side by side, none of them exported: the symbol tables stay
/// short, so the code starts in the file's second page, which is the page that
/// the scripted scans map.
fn source() -> String {
    (0..512)
        .map(|n| format!("__attribute__((used)) static void fixture_{n}(void) {{}}\n"))
        .collect()
}

fn library() -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let source_path = dir.path().join("fixture.c");
        let built = dir.path().join("fixture.so");
        std::fs::write(&source_path, source()).unwrap();
        let status = Command::new("gcc")
            .args(["-shared", "-fPIC", "-O2", "-fno-ipa-icf", "-o"])
            .arg(&built)
            .arg(&source_path)
            .status()
            .unwrap();
        assert!(status.success(), "gcc builds the fixture library");
        std::fs::read(&built).unwrap()
    })
}

/// Writes one more copy of the library at `path`.
pub(crate) fn write_fixture_library(path: &Path) {
    std::fs::write(path, library()).unwrap();
}

/// The function starts in the first page that is full of them, in order: a
/// test that scripts one mapped page can hold all its places there. A file
/// without such a page, as a copied system library, gives all its starts.
pub(crate) fn function_places(inspected: &InspectedObject) -> Vec<u64> {
    let mut pages: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for start in &inspected.function_starts {
        pages.entry(start & !0xfff).or_default().push(*start);
    }
    pages
        .into_values()
        .find(|starts| starts.len() > 128)
        .unwrap_or_else(|| inspected.function_starts.clone())
}
