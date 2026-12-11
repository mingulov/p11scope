//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Structural guards: properties that must hold by construction and
//! cannot be pinned by behavior alone (absence of `Clone`, manual
//! bounded `Debug`). Each guard fails if the forbidden shape returns,
//! so it kills the corresponding mutant (see MUTATION.md).

use std::path::PathBuf;

fn src_file(name: &str) -> String {
    // Runtime (not compile-time) manifest dir: remote-built test
    // binaries run here with `CARGO_MANIFEST_DIR` set to this package.
    let path = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("src")
        .join(name);
    std::fs::read_to_string(&path).expect("crate source present")
}

/// Derive tokens on `#[derive(...)]` lines only (doc comments often name
/// the forbidden traits while forbidding them).
fn derives_in(window: &[&str]) -> String {
    window
        .iter()
        .filter(|line| line.trim_start().starts_with("#[derive"))
        .copied()
        .collect::<Vec<_>>()
        .join(",")
}

/// Source lines above the struct declaration (`struct Metered<` etc.).
fn window_above<'a>(lines: &'a [&'a str], number: usize) -> &'a [&'a str] {
    &lines[number.saturating_sub(6)..number]
}

/// `Metered` must never implement `Clone`: cloning a table copies every
/// entry with no credit. `Clone` appears in `metered.rs` only in trait
/// bounds (`K: Clone` for cursors) and `key.clone()` calls, never in a
/// derive or impl for `Metered` itself.
#[test]
fn metered_has_no_clone() {
    let source = src_file("metered.rs");
    let lines: Vec<&str> = source.lines().collect();
    for (number, line) in lines.iter().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        if line.contains("struct Metered<") {
            assert!(
                !derives_in(window_above(&lines, number)).contains("Clone"),
                "Metered must not derive Clone (whole-table copy without credit)"
            );
        }
        assert!(
            !code.contains("impl") || !code.contains("Clone for Metered"),
            "metered.rs:{} implements Clone for Metered: {line}",
            number + 1
        );
    }
}

/// `Credit` and `IoPermit` must never implement `Clone` (or `Copy`): an
/// allowance or a paid permit cannot be duplicated; the only deliberate
/// copy is `Credit::snapshot`.
#[test]
fn credit_and_permit_have_no_clone_or_copy() {
    let source = src_file("credit.rs");
    let lines: Vec<&str> = source.lines().collect();
    for (number, line) in lines.iter().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        if line.contains("struct Credit<") || line.contains("struct IoPermit<") {
            let derives = derives_in(window_above(&lines, number));
            assert!(
                !derives.contains("Clone") && !derives.contains("Copy"),
                "Credit/IoPermit must not derive Clone/Copy (duplicated allowance)"
            );
        }
        assert!(
            !code.contains("Clone for Credit")
                && !code.contains("Clone for IoPermit")
                && !code.contains("Copy for Credit")
                && !code.contains("Copy for IoPermit"),
            "credit.rs:{} implements Clone/Copy: {line}",
            number + 1
        );
    }
}

/// `Metered` and `Credit` debug through manual bounded impls, never a
/// derived entry dump.
#[test]
fn debug_is_manual_and_bounded() {
    let metered = src_file("metered.rs");
    assert!(
        metered.contains("impl<C: Table> std::fmt::Debug for Metered<C>"),
        "Metered keeps its manual bounded Debug"
    );
    let lines: Vec<&str> = metered.lines().collect();
    for (number, line) in lines.iter().enumerate() {
        if line.contains("struct Metered<") {
            assert!(
                !derives_in(window_above(&lines, number)).contains("Debug"),
                "Metered must not derive Debug (entries would print for free)"
            );
        }
    }
    let credit = src_file("credit.rs");
    assert!(
        credit.contains("impl<C: Clock> std::fmt::Debug for Credit<C>"),
        "Credit keeps its manual Debug"
    );
}

/// Unordered containers offer no `retain`: without an order there is no
/// bounded resume position (CALLERS.md §9.11). The `HashMap`/`HashSet`
/// impl blocks must not grow one.
#[test]
fn hash_tables_have_no_retain() {
    let source = src_file("metered.rs");
    let mut current: &str = "";
    for (number, line) in source.lines().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        if code.contains("impl<") && code.contains("Metered<") {
            current = if code.contains("HashMap") {
                "hashmap"
            } else if code.contains("HashSet") {
                "hashset"
            } else {
                "other"
            };
        }
        if (current == "hashmap" || current == "hashset") && code.contains("pub fn retain") {
            panic!(
                "metered.rs:{} adds retain to an unordered table: {line}",
                number + 1
            );
        }
    }
}
