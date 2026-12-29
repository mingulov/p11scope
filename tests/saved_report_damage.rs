//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A saved report that lost a part, or names a thing twice, is refused by
//! `inventory diff` and `inventory cbom`, not read as a smaller one.

use serde_json::Value;
use std::path::Path;
use std::process::Command;

const INVENTORY: &[u8] = include_bytes!("fixtures/cbom/inventory-with-crypto.json");
const DEPARTED: &[u8] = include_bytes!("fixtures/nullable-pairs/inventory-some.json");
const PROFILE: &[u8] = include_bytes!("fixtures/nullable-pairs/profile-some.json");

fn remove(document: &mut Value, pointer: &str) {
    let (parent, key) = pointer.rsplit_once('/').expect(pointer);
    document
        .pointer_mut(parent)
        .and_then(Value::as_object_mut)
        .and_then(|fields| fields.remove(key))
        .expect(pointer);
}

/// Runs `cbom` (and `diff` for an inventory) on the damaged file.
fn refused(name: &str, document: &Value, diff_too: bool, expected: &str) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("damaged.json");
    std::fs::write(&path, serde_json::to_vec(document).unwrap()).unwrap();
    let run = |args: &[&Path]| {
        Command::new(env!("CARGO_BIN_EXE_p11scope"))
            .arg("inventory")
            .args(args)
            .output()
            .unwrap()
    };
    let mut outputs = vec![("cbom", run(&[Path::new("cbom"), &path]))];
    if diff_too {
        outputs.push(("diff", run(&[Path::new("diff"), &path, &path])));
    }
    for (who, output) in outputs {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{who}, {name}: {stderr}");
        assert!(stderr.contains(expected), "{who}, {name}: {stderr}");
        assert!(stderr.contains("damaged.json"), "{who}, {name}: {stderr}");
        assert!(output.stdout.is_empty(), "{who}, {name}");
    }
}

#[test]
fn a_profile_without_a_part_is_refused() {
    let good: Value = serde_json::from_slice(PROFILE).unwrap();
    for pointer in [
        "/mechanisms",
        "/capture",
        "/capture/modules",
        "/capture/scope",
        "/evidence",
        "/evidence/completeness",
        "/functions",
        "/sessions",
        "/templates",
    ] {
        let mut document = good.clone();
        remove(&mut document, pointer);
        let field = format!("root{}: missing required field", pointer.replace('/', "."));
        refused(pointer, &document, false, &field);
        refused(
            pointer,
            &document,
            false,
            "another p11scope version wrote it",
        );
    }
}

#[test]
fn a_profile_row_with_a_wrong_count_is_refused() {
    let good: Value = serde_json::from_slice(PROFILE).unwrap();
    for field in ["errors", "calls", "mechanism"] {
        let mut document = good.clone();
        document["mechanisms"] = serde_json::json!([{"mechanism": 1, "calls": 1, "errors": 0}]);
        document["mechanisms"][0][field] = "0".into();
        let expected = format!("root.mechanisms[0].{field}: expected u64");
        refused(field, &document, false, &expected);
    }
}

#[test]
fn an_inventory_without_a_part_of_its_rows_is_refused() {
    let departed: Value = serde_json::from_slice(DEPARTED).unwrap();
    let module = departed["modules"]
        .as_array()
        .unwrap()
        .iter()
        .position(|module| !module["departed_use"].is_null())
        .expect("a departed aggregate");
    for field in [
        "folded_instances",
        "folded_instances_saturated",
        "folded_instances_dropped",
    ] {
        let mut document = departed.clone();
        remove(
            &mut document,
            &format!("/modules/{module}/departed_use/{field}"),
        );
        refused(
            field,
            &document,
            true,
            &format!(".departed_use.{field}: missing required field"),
        );
    }
    let good: Value = serde_json::from_slice(INVENTORY).unwrap();
    for slot in [
        "class",
        "key_type",
        "token",
        "value_len",
        "modulus_bits",
        "ec_params",
        "parameter_set",
    ] {
        let mut document = good.clone();
        remove(
            &mut document,
            &format!("/object_observations/objects/0/established/{slot}"),
        );
        refused(
            slot,
            &document,
            true,
            &format!(".established.{slot}: missing required field"),
        );
    }
    for pointer in [
        "/layer_totals",
        "/prearm",
        "/budgets/instances",
        "/callers/0/launched_by",
    ] {
        let mut document = good.clone();
        remove(&mut document, pointer);
        refused(pointer, &document, true, "missing required field");
    }
}

#[test]
fn a_repeated_or_unknown_id_is_refused() {
    let good: Value = serde_json::from_slice(INVENTORY).unwrap();
    let repeat = |pointer: &str| {
        let mut document = good.clone();
        let rows = document
            .pointer_mut(pointer)
            .unwrap()
            .as_array_mut()
            .unwrap();
        let again = rows[0].clone();
        rows.push(again);
        document
    };
    refused(
        "an object twice",
        &repeat("/object_observations/objects"),
        true,
        "duplicate object id",
    );
    refused(
        "an instance twice",
        &repeat("/instances"),
        true,
        "duplicate instance id",
    );
    let mut document = good.clone();
    document["object_observations"]["key_operations"][0]["object"] = 4_000_000.into();
    refused(
        "a key operation on no object",
        &document,
        true,
        "key_operations[0].object: dangling reference",
    );
}
