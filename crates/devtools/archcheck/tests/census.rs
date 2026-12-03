// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Field-census tests (M0.3 step 1, plus the I2 admit pattern).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use p11scope_archcheck::census;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn stage_fixture(name: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir =
        std::env::temp_dir().join(format!("archcheck-{}-{}-{}", name, std::process::id(), id));
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    copy_dir(&src, &dir);
    dir
}

fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    let mut entries: Vec<_> = std::fs::read_dir(src)
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let target = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

#[test]
fn census_lists_collection_fields_and_classifies_metered() {
    let root = stage_fixture("census");
    let owners = ["Engine".to_owned(), "CallerRegistry".to_owned()];
    let rows = census::collection_fields(&root.join("src"), &owners).unwrap();
    let summary: Vec<(String, String, String, bool)> = rows
        .iter()
        .map(|row| {
            (
                row.owner.clone(),
                row.field.clone(),
                row.container.clone(),
                row.metered,
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            (
                "Engine".to_owned(),
                "modules".to_owned(),
                "HashMap".to_owned(),
                false
            ),
            (
                "Engine".to_owned(),
                "callers".to_owned(),
                "HashMap".to_owned(),
                true
            ),
            (
                "Engine".to_owned(),
                "retired".to_owned(),
                "Vec".to_owned(),
                false
            ),
            (
                "CallerRegistry".to_owned(),
                "edges".to_owned(),
                "BTreeMap".to_owned(),
                false
            ),
            (
                "CallerRegistry".to_owned(),
                "pending".to_owned(),
                "VecDeque".to_owned(),
                true
            ),
            (
                "CallerRegistry".to_owned(),
                "seen".to_owned(),
                "HashSet".to_owned(),
                false
            ),
            (
                "CallerRegistry".to_owned(),
                "order".to_owned(),
                "BTreeSet".to_owned(),
                false
            ),
        ],
        "unexpected census rows: {rows:?}"
    );
    // Plain fields and structs outside the owner list are not census rows.
    assert!(
        rows.iter()
            .all(|row| row.field != "tick" && row.owner != "Unowned"),
        "{rows:?}"
    );
    for row in &rows {
        assert!(row.line > 0, "{row:?}");
        assert!(!row.ty.is_empty(), "{row:?}");
        assert!(row.file.ends_with(".rs"), "{row:?}");
        assert!(!row.optional, "{row:?}");
    }
}

#[test]
fn census_reports_optional_collections() {
    // `Option<BTreeMap<…>>` is an owned table when `Some`: it is a census
    // row with the wrapper recorded, as is `Option` around `Metered<…>`.
    let root = stage_fixture("census_option");
    let owners = ["Engine".to_owned()];
    let rows = census::collection_fields(&root.join("src"), &owners).unwrap();
    let summary: Vec<(String, String, bool, bool)> = rows
        .iter()
        .map(|row| {
            (
                row.field.clone(),
                row.container.clone(),
                row.metered,
                row.optional,
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            ("optional".to_owned(), "BTreeMap".to_owned(), false, true),
            ("direct".to_owned(), "BTreeMap".to_owned(), false, false),
            ("maybe_metered".to_owned(), "HashMap".to_owned(), true, true),
        ],
        "unexpected census rows: {rows:?}"
    );
    let optional = rows.iter().find(|row| row.field == "optional").unwrap();
    assert!(
        optional.ty.contains("Option"),
        "wrapper lost from type text: {}",
        optional.ty
    );
    for row in &rows {
        assert!(row.line > 0, "{row:?}");
        assert!(row.file.ends_with(".rs"), "{row:?}");
    }
}

#[test]
fn census_reports_tuple_and_enum_fields() {
    // Tuple positions are named `0`, `1`, …; enum variant fields are
    // `Variant.field` / `Variant.0`. All route through the same visitor.
    let root = stage_fixture("census_tuple");
    let owners = ["Engine".to_owned(), "Named".to_owned(), "Load".to_owned()];
    let rows = census::collection_fields(&root.join("src"), &owners).unwrap();
    let summary: Vec<(String, String, String, bool, bool)> = rows
        .iter()
        .map(|row| {
            (
                row.owner.clone(),
                row.field.clone(),
                row.container.clone(),
                row.metered,
                row.optional,
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            (
                "Engine".to_owned(),
                "0".to_owned(),
                "Vec".to_owned(),
                false,
                false
            ),
            (
                "Engine".to_owned(),
                "1".to_owned(),
                "BTreeMap".to_owned(),
                false,
                true
            ),
            (
                "Named".to_owned(),
                "direct".to_owned(),
                "Vec".to_owned(),
                false,
                false
            ),
            (
                "Load".to_owned(),
                "Table.0".to_owned(),
                "HashMap".to_owned(),
                false,
                false
            ),
            (
                "Load".to_owned(),
                "Named.seen".to_owned(),
                "HashSet".to_owned(),
                false,
                false
            ),
            (
                "Load".to_owned(),
                "Named.pending".to_owned(),
                "VecDeque".to_owned(),
                false,
                false
            ),
        ],
        "unexpected census rows: {rows:?}"
    );
}

#[test]
fn census_recognises_admit_metering_pattern() {
    // I2: the pre-charged I/O layer passes `admit: &mut dyn FnMut() ->
    // bool`; the census must list those sites so the credit lane can sort
    // them.
    let root = stage_fixture("census");
    let sites = census::admit_sites(&root.join("src")).unwrap();
    let summary: Vec<(String, String)> = sites
        .iter()
        .map(|site| (site.function.clone(), site.param.clone()))
        .collect();
    assert_eq!(
        summary,
        vec![
            ("Engine::poll".to_owned(), "admit".to_owned()),
            ("drain".to_owned(), "admit".to_owned()),
        ],
        "unexpected admit sites: {sites:?}"
    );
    for site in &sites {
        assert!(site.line > 0, "{site:?}");
    }
}
