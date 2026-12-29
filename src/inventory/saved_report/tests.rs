//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The published schemas and the reader agree on what a report has to hold.

use super::required::NOT_INSISTED_ON;
use super::*;
use std::collections::BTreeSet;

const INVENTORY_SCHEMA: &str = include_str!("../../../docs/schema/inventory-v1.schema.json");
const OBJECT_SCHEMA: &str =
    include_str!("../../../docs/schema/inventory-v1-object-observations.schema.json");
const PROFILE_SCHEMA: &str = include_str!("../../../docs/schema/observed-profile-v3.schema.json");

/// Every object key of `value`: the pointer of its object, the path without row
/// numbers and the key. One of each path is enough.
fn keys(
    value: &Value,
    pointer: &str,
    path: &str,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<(String, String, String)>,
) {
    match value {
        Value::Object(fields) => {
            for (key, field) in fields {
                let named = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                if seen.insert(named.clone()) {
                    out.push((pointer.to_owned(), named.clone(), key.clone()));
                }
                let step = key.replace('~', "~0").replace('/', "~1");
                keys(field, &format!("{pointer}/{step}"), &named, seen, out);
            }
        }
        Value::Array(rows) => {
            for (i, row) in rows.iter().enumerate() {
                keys(
                    row,
                    &format!("{pointer}/{i}"),
                    &format!("{path}[]"),
                    seen,
                    out,
                );
            }
        }
        _ => {}
    }
}

/// A report that no longer matches its schema after losing one field is not
/// read, unless the reader says that it does not insist on that field.
#[test]
fn a_report_without_a_required_part_is_refused() {
    let validator = |text: &str| {
        jsonschema::validator_for(&serde_json::from_str::<Value>(text).unwrap()).unwrap()
    };
    let inventory = validator(INVENTORY_SCHEMA);
    let objects = validator(OBJECT_SCHEMA);
    let profile = validator(PROFILE_SCHEMA);
    let valid = |document: &Value| {
        if document["schema"] == SCHEMA_INVENTORY_V1 {
            inventory.is_valid(document)
                && document
                    .get("object_observations")
                    .is_none_or(|section| objects.is_valid(section))
        } else {
            profile.is_valid(document)
        }
    };
    let fixtures: [&[u8]; 4] = [
        include_bytes!("../../../tests/fixtures/cbom/inventory-with-crypto.json"),
        include_bytes!("../../../tests/fixtures/nullable-pairs/inventory-some.json"),
        include_bytes!("../../../tests/fixtures/nullable-pairs/inventory-scan.json"),
        include_bytes!("../../../tests/fixtures/nullable-pairs/profile-some.json"),
    ];
    let mut read = Vec::new();
    let mut refused = 0;
    for bytes in fixtures {
        let good: Value = serde_json::from_slice(bytes).unwrap();
        assert!(valid(&good), "a fixture does not match its schema");
        report_from(&good, InputLimits::default()).expect("a fixture is read");
        let mut all = Vec::new();
        keys(&good, "", "", &mut BTreeSet::new(), &mut all);
        for (pointer, path, key) in all {
            let mut damaged = good.clone();
            damaged
                .pointer_mut(&pointer)
                .and_then(Value::as_object_mut)
                .expect("pointer")
                .remove(&key);
            // Without its name a document is no report at all.
            if key == "schema" || valid(&damaged) {
                continue;
            }
            if NOT_INSISTED_ON.contains(&path.as_str()) {
                continue;
            }
            if report_from(&damaged, InputLimits::default()).is_ok() {
                read.push(path);
            } else {
                refused += 1;
            }
        }
    }
    assert!(read.is_empty(), "read without: {read:?}");
    assert!(refused > 300, "only {refused} parts were tried");
}
