//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Makedev-verdict pins: the exact-multiset allowlist over production
//! `makedev(` sites (the reviewed bridge plus the same-domain encoder)
//! and its negative controls. Split byte-identical out of
//! `tests/identity_guards.rs` (which owns the ratchet row).

#[path = "identity_guards/scan.rs"]
mod scan;

use scan::{hits_in_file, production_hits, scan_text, single_item_inner_in_file};

/// The no-new-bridge guard: every production `makedev(` site must be a
/// reviewed entry below: the bridge, or a same-domain encoder with its
/// justification. `makedev` builds the userspace `st_dev` layout, so any
/// new production use either compares across device domains (the btrfs
/// trap in `crates/shared/scopekit-procfs/src/maps.rs`) or needs a reviewed
/// same-domain justification in the allowlist. Test fixtures may build
/// `st_dev` values freely; they are excluded by [`scan::test_ranges`] and the
/// test-file rules, never by name.
///
/// Pins `MappedFile::key_is_identity` (`src/discovery/identity/file_proofs_keys.rs`): the
/// single reviewed bridge, which compares a `makedev`-rebuilt maps pair
/// with fstat identity only on `KEY_IS_IDENTITY_FILESYSTEMS`. Plus the
/// one reviewed same-domain encoder: `MapsDev::to_stat`
/// (`crates/shared/scopekit-identity/src/dev.rs`) builds the `st_dev`
/// word from a rendered pair with no comparison and no filesystem
/// claim; the comparison and the gate stay in `key_is_identity` until
/// the `file` module owns the bridge at the switch.
///
/// The pin is per entry (file, function, line, occurrence), compared
/// as an exact multiset: a moved, removed, or duplicated site reds, as
/// does any redistribution of hits between entries — including a second
/// call on an already-pinned line. A bare total count would accept the
/// bridge losing its call while the encoder gains a second one, so the
/// count assert is gone on purpose.
struct AllowedMakedevSite {
    file: &'static str,
    func: &'static str,
    line: usize,
    occurrence: usize,
    reason: &'static str,
}

const ALLOWED_MAKEDEV_SITES: &[AllowedMakedevSite] = &[
    AllowedMakedevSite {
        file: "src/discovery/identity/file_proofs_keys.rs",
        func: "key_is_identity",
        line: 213,
        occurrence: 0,
        reason: "the reviewed bridge: compares a makedev-rebuilt maps pair \
                 with fstat identity only on KEY_IS_IDENTITY_FILESYSTEMS",
    },
    AllowedMakedevSite {
        file: "crates/shared/scopekit-identity/src/dev.rs",
        func: "to_stat",
        line: 146,
        occurrence: 0,
        reason: "pure same-domain encoder: builds the st_dev word from a \
                 rendered pair; no comparison, no filesystem claim",
    },
];

/// Exact-multiset verdict over observed `(file, func, line,
/// occurrence)` hits: `Ok` iff the sorted hits equal the sorted
/// allowlist entries. Pure so the redistribution cases below execute
/// without mutating the tree.
fn check_makedev_allowlist(hits: &[(String, String, usize, usize)]) -> Result<(), String> {
    let mut observed: Vec<(&str, &str, usize, usize)> = hits
        .iter()
        .map(|(rel, func, line, occurrence)| (rel.as_str(), func.as_str(), *line, *occurrence))
        .collect();
    observed.sort();
    let expected: Vec<(&str, &str, usize, usize)> = {
        let mut entries: Vec<(&str, &str, usize, usize)> = ALLOWED_MAKEDEV_SITES
            .iter()
            .map(|site| (site.file, site.func, site.line, site.occurrence))
            .collect();
        entries.sort();
        entries
    };
    if observed == expected {
        return Ok(());
    }
    let mut missing: Vec<String> = Vec::new();
    for site in ALLOWED_MAKEDEV_SITES {
        if !observed.contains(&(site.file, site.func, site.line, site.occurrence)) {
            missing.push(format!(
                "{}:{} in `{}` ({})",
                site.file, site.line, site.func, site.reason
            ));
        }
    }
    let mut unexpected: Vec<String> = Vec::new();
    for (rel, func, line, occurrence) in &observed {
        if !expected.contains(&(*rel, *func, *line, *occurrence)) {
            unexpected.push(format!("{rel}:{line} occurrence {occurrence} in `{func}`"));
        }
    }
    Err(format!(
        "production `makedev(` sites do not match the reviewed allowlist; a maps/fstat \
         comparison here is a device-domain bridge (see the `Device::from_kdev` docs). \
         Same-domain uses need a reviewed allowlist entry with justification; a moved entry \
         needs re-pinning with review.\nmissing reviewed entries:\n{}\nunexpected hits:\n{}",
        missing.join("\n"),
        unexpected.join("\n"),
    ))
}

#[test]
fn no_new_production_makedev_bridge() {
    let hits = production_hits("makedev(");
    let observed: Vec<(String, String, usize, usize)> = hits
        .iter()
        .map(|hit| {
            (
                hit.rel.clone(),
                hit.func.clone(),
                hit.line_no,
                hit.occurrence,
            )
        })
        .collect();
    if let Err(report) = check_makedev_allowlist(&observed) {
        let texts: Vec<String> = hits
            .iter()
            .map(|hit| {
                format!(
                    "{}:{} in `{}`: {}",
                    hit.rel, hit.line_no, hit.func, hit.text
                )
            })
            .collect();
        panic!("{report}\nobserved hit texts:\n{}", texts.join("\n"));
    }
    let body = single_item_inner_in_file(
        "src/discovery/identity/file_proofs_keys.rs",
        "MappedFile::key_is_identity",
    );
    assert!(
        body.contains("KEY_IS_IDENTITY_FILESYSTEMS"),
        "the reviewed bridge lost its filesystem gate; without it the `makedev` comparison \
         runs on btrfs/overlay too",
    );
}

/// The allowlist verdict accepts exactly the reviewed entries.
/// Hits arrive deliberately unsorted relative to the sorted tuple
/// order (`src/...` before `crates/...`): the verdict sorts both
/// sides, so removing either sort reds here.
#[test]
fn makedev_allowlist_accepts_exact_entries() {
    let hits = [
        (
            "src/discovery/identity/file_proofs_keys.rs".to_string(),
            "key_is_identity".to_string(),
            213,
            0,
        ),
        (
            "crates/shared/scopekit-identity/src/dev.rs".to_string(),
            "to_stat".to_string(),
            146,
            0,
        ),
    ];
    assert!(check_makedev_allowlist(&hits).is_ok());
}

/// Bridge call removed: one hit cannot satisfy two entries.
#[test]
fn makedev_allowlist_rejects_bridge_removed() {
    let hits = [(
        "crates/shared/scopekit-identity/src/dev.rs".to_string(),
        "to_stat".to_string(),
        146,
        0,
    )];
    let report = check_makedev_allowlist(&hits).expect_err("bridge removal must red");
    assert!(report.contains("missing reviewed entries"), "{report}");
    assert!(report.contains("key_is_identity"), "{report}");
}

/// Duplicate encoder call on another line: the extra hit matches no
/// entry.
#[test]
fn makedev_allowlist_rejects_duplicate_encoder() {
    let hits = [
        (
            "src/discovery/identity/file_proofs_keys.rs".to_string(),
            "key_is_identity".to_string(),
            213,
            0,
        ),
        (
            "crates/shared/scopekit-identity/src/dev.rs".to_string(),
            "to_stat".to_string(),
            146,
            0,
        ),
        (
            "crates/shared/scopekit-identity/src/dev.rs".to_string(),
            "to_stat".to_string(),
            147,
            0,
        ),
    ];
    let report = check_makedev_allowlist(&hits).expect_err("a duplicate call must red");
    assert!(report.contains("unexpected hits"), "{report}");
}

/// Duplicate encoder call on the SAME pinned line: the second
/// occurrence (ordinal 1) matches no entry. A per-line key would
/// merge the two calls and stay green.
#[test]
fn makedev_allowlist_rejects_same_line_duplicate() {
    let hits = [
        (
            "src/discovery/identity/file_proofs_keys.rs".to_string(),
            "key_is_identity".to_string(),
            213,
            0,
        ),
        (
            "crates/shared/scopekit-identity/src/dev.rs".to_string(),
            "to_stat".to_string(),
            146,
            0,
        ),
        (
            "crates/shared/scopekit-identity/src/dev.rs".to_string(),
            "to_stat".to_string(),
            146,
            1,
        ),
    ];
    let report = check_makedev_allowlist(&hits).expect_err("a same-line duplicate must red");
    assert!(report.contains("unexpected hits"), "{report}");
    assert!(report.contains("occurrence 1"), "{report}");
}

/// The scanner emits one hit per needle occurrence: two calls on one
/// production line yield two hits with ordinals 0 and 1. Without
/// this, the verdict above could never observe a same-line duplicate.
#[test]
fn makedev_scanner_emits_one_hit_per_occurrence() {
    let text = "fn bridge() -> u64 {\n    libc::makedev(0, 1) + libc::makedev(0, 2)\n}\n";
    let hits = hits_in_file(&scan_text("sample.rs", text), "makedev(");
    assert_eq!(
        hits.len(),
        2,
        "two calls on one line must yield two hits, got {hits:?}"
    );
    assert_eq!((hits[0].line_no, hits[0].occurrence), (2, 0));
    assert_eq!((hits[1].line_no, hits[1].occurrence), (2, 1));
    assert_eq!(hits[0].func, "bridge");
}

/// Redistribution: the bridge loses its call while the encoder gains
/// a second one. Total count is unchanged, so only the exact-entry
/// comparison reds.
#[test]
fn makedev_allowlist_rejects_redistribution() {
    let hits = [
        (
            "crates/shared/scopekit-identity/src/dev.rs".to_string(),
            "to_stat".to_string(),
            146,
            0,
        ),
        (
            "crates/shared/scopekit-identity/src/dev.rs".to_string(),
            "to_stat".to_string(),
            147,
            0,
        ),
    ];
    let report = check_makedev_allowlist(&hits).expect_err("redistribution must red");
    assert!(report.contains("missing reviewed entries"), "{report}");
    assert!(report.contains("unexpected hits"), "{report}");
}

/// A moved entry reds: the line is part of the stable key, so moving
/// the reviewed call even by one line needs re-pinning with review.
#[test]
fn makedev_allowlist_rejects_moved_entry() {
    let hits = [
        (
            "src/discovery/identity/file_proofs_keys.rs".to_string(),
            "key_is_identity".to_string(),
            175,
            0,
        ),
        (
            "crates/shared/scopekit-identity/src/dev.rs".to_string(),
            "to_stat".to_string(),
            146,
            0,
        ),
    ];
    let report = check_makedev_allowlist(&hits).expect_err("a moved entry must red");
    assert!(report.contains("re-pinning with review"), "{report}");
}
