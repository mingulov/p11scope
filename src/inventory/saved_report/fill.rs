//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! For tests: a document with every part that its schema requires, so that a
//! test writes only the parts it is about. A missing part gets the emptiest
//! value its schema allows.

use serde_json::{Map, Value, json};

use super::required::{INVENTORY, OBJECTS, PROFILE, Walk};
use crate::render::SCHEMA_INVENTORY_V1;

pub(crate) fn complete(document: &mut Value) {
    if document["schema"] == SCHEMA_INVENTORY_V1 {
        fill(&Walk { root: &INVENTORY }, &INVENTORY, document);
        if let Some(section) = document.get_mut("object_observations") {
            fill(&Walk { root: &OBJECTS }, &OBJECTS, section);
        }
    } else {
        fill(&Walk { root: &PROFILE }, &PROFILE, document);
    }
}

fn resolve<'a>(walk: &Walk<'a>, schema: &'a Value) -> &'a Value {
    match schema.get("$ref").and_then(Value::as_str) {
        Some(reference) => walk
            .root
            .pointer(reference.trim_start_matches('#'))
            .expect("a schema reference"),
        None => schema,
    }
}

fn parts(list: Option<&Value>) -> impl Iterator<Item = &Value> {
    list.and_then(Value::as_array).into_iter().flatten()
}

fn fill<'a>(walk: &Walk<'a>, schema: &'a Value, value: &mut Value) {
    let schema = resolve(walk, schema);
    for part in parts(schema.get("allOf")) {
        fill(walk, part, value);
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(branch) = parts(schema.get(key)).find(|branch| walk.fits(branch, value)) {
            fill(walk, branch, value);
        }
    }
    if let Some(condition) = schema.get("if") {
        let next = if walk.holds(condition, value) {
            schema.get("then")
        } else {
            schema.get("else")
        };
        if let Some(next) = next {
            fill(walk, next, value);
        }
    }
    let properties = schema.get("properties");
    match value {
        Value::Object(fields) => {
            for key in parts(schema.get("required")).filter_map(Value::as_str) {
                if !fields.contains_key(key) {
                    let empty = properties
                        .and_then(|known| known.get(key))
                        .map_or(Value::Null, |part| emptiest(walk, part));
                    fields.insert(key.to_owned(), empty);
                }
            }
            for (key, field) in fields {
                if let Some(part) = properties.and_then(|known| known.get(key)) {
                    fill(walk, part, field);
                }
            }
        }
        Value::Array(entries) => {
            if let Some(items) = schema.get("items") {
                for entry in entries {
                    fill(walk, items, entry);
                }
            }
        }
        _ => {}
    }
}

fn emptiest<'a>(walk: &Walk<'a>, schema: &'a Value) -> Value {
    let schema = resolve(walk, schema);
    if let Some(only) = schema.get("const") {
        return only.clone();
    }
    if let Some(first) = parts(schema.get("enum")).next() {
        return first.clone();
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(branches) = schema.get(key).and_then(Value::as_array) {
            let branch = branches
                .iter()
                .find(|branch| branch["type"] == "null")
                .unwrap_or(&branches[0]);
            return emptiest(walk, branch);
        }
    }
    let kinds = match &schema["type"] {
        Value::Array(names) => names.clone(),
        name => vec![name.clone()],
    };
    if kinds.iter().any(|kind| kind == "null") {
        return Value::Null;
    }
    match kinds.first().and_then(Value::as_str) {
        Some("string") => json!(""),
        Some("integer" | "number") => json!(0),
        Some("boolean") => json!(false),
        Some("array") => json!([]),
        Some("object") => {
            let mut object = Value::Object(Map::new());
            fill(walk, schema, &mut object);
            object
        }
        _ => Value::Null,
    }
}
