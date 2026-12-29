//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A report that lost a part is not read as a smaller one: every part that the
//! published schema of its document requires has to be there. The schemas
//! themselves are the list, so a new required field is checked without a
//! change here. Only presence is checked; types and values are the typed
//! reader's.

use anyhow::{Result, bail};
use serde_json::Value;
use std::sync::LazyLock;

pub(super) enum Document {
    Inventory,
    Profile,
}

/// Required parts that reports of earlier 0.8 builds lack under the same
/// schema version, and that the reader takes nothing from. Nothing else may
/// be listed here: a field that the reader takes is always required.
pub(super) const NOT_INSISTED_ON: &[&str] = &[
    "budgets.callers.late_refused",
    "budgets.callers.retired",
    "budgets.callers.retired_with_calls",
    "budgets.departed_use",
    "budgets.edges.folded",
    "budgets.edges.folded_entries",
    "budgets.native_departed",
    "edges[].entries.coverage.maybe_uncounted_before_ns",
    "edges[].entries.coverage.uncounted_before_ns",
    "evidence.coverage_retired_slots",
    "evidence.learned_proof_gaps",
    "evidence.member_stop_attached",
    "evidence.member_stop_unattached",
    "evidence.nest_suppressed",
    "evidence.nest_untracked",
    "evidence.pid_descendant_gaps_admitted",
    "evidence.unseen_programs",
    "modules[].departed_use.entries.coverage.mapped_before_watch",
    "modules[].departed_use.entries.coverage.maybe_mapped_before_watch",
    "modules[].departed_use.entries.coverage.maybe_uncounted_before_max_ns",
    "modules[].departed_use.entries.coverage.uncounted_before_max_ns",
    "modules[].departed_use.entries.coverage.until_min_ns",
    "observation.semantic_capture.continued_across_misses",
    "observation.semantic_capture.hook_misses",
];

fn parsed(text: &str) -> Value {
    serde_json::from_str(text).expect("the embedded schema is JSON")
}
pub(super) static INVENTORY: LazyLock<Value> = LazyLock::new(|| {
    parsed(include_str!(
        "../../../docs/schema/inventory-v1.schema.json"
    ))
});
// The key section has its own, fuller contract.
pub(super) static OBJECTS: LazyLock<Value> = LazyLock::new(|| {
    parsed(include_str!(
        "../../../docs/schema/inventory-v1-object-observations.schema.json"
    ))
});
pub(super) static PROFILE: LazyLock<Value> = LazyLock::new(|| {
    parsed(include_str!(
        "../../../docs/schema/observed-profile-v3.schema.json"
    ))
});

/// Refuses `document` when a required part is missing, and names it.
pub(super) fn parts(value: &Value, document: Document) -> Result<()> {
    match document {
        Document::Inventory => {
            check(&INVENTORY, value, "")?;
            match value.get("object_observations") {
                Some(section) => check(&OBJECTS, section, "object_observations"),
                None => Ok(()),
            }
        }
        Document::Profile => check(&PROFILE, value, ""),
    }
}

fn check(root: &Value, value: &Value, at: &str) -> Result<()> {
    if let Some(missing) = (Walk { root }).missing(root, value, at) {
        bail!("root.{missing}: missing required field");
    }
    Ok(())
}

pub(super) struct Walk<'a> {
    pub(super) root: &'a Value,
}
impl Walk<'_> {
    /// The path of the first required part of `value` that `schema` does not
    /// find, or nothing.
    fn missing(&self, schema: &Value, value: &Value, at: &str) -> Option<String> {
        if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
            let target = self.root.pointer(reference.trim_start_matches('#'))?;
            return self.missing(target, value, at);
        }
        for part in rows(schema.get("allOf")) {
            if let Some(found) = self.missing(part, value, at) {
                return Some(found);
            }
        }
        for key in ["anyOf", "oneOf"] {
            // One alternative of the value's own type has to be whole.
            let mut first = None;
            let mut whole = false;
            for branch in rows(schema.get(key)).filter(|branch| self.fits(branch, value)) {
                match self.missing(branch, value, at) {
                    None => whole = true,
                    found => first = first.or(found),
                }
            }
            if !whole && first.is_some() {
                return first;
            }
        }
        if let Some(condition) = schema.get("if") {
            let next = if self.holds(condition, value) {
                schema.get("then")
            } else {
                schema.get("else")
            };
            if let Some(found) = next.and_then(|next| self.missing(next, value, at)) {
                return Some(found);
            }
        }
        match value {
            Value::Object(fields) => {
                let dependent = schema
                    .get("dependentRequired")
                    .and_then(Value::as_object)
                    .into_iter()
                    .flatten()
                    .filter(|(key, _)| fields.contains_key(*key))
                    .flat_map(|(_, needed)| rows(Some(needed)));
                for key in rows(schema.get("required"))
                    .chain(dependent)
                    .filter_map(Value::as_str)
                {
                    let path = join(at, key);
                    if !fields.contains_key(key) && !not_insisted_on(&path) {
                        return Some(path);
                    }
                }
                let properties = schema.get("properties").and_then(Value::as_object);
                let others = schema.get("additionalProperties");
                for (key, field) in fields {
                    let next = properties.and_then(|known| known.get(key)).or(others);
                    if let Some(found) =
                        next.and_then(|next| self.missing(next, field, &join(at, key)))
                    {
                        return Some(found);
                    }
                }
                None
            }
            Value::Array(entries) => {
                let items = schema.get("items")?;
                entries
                    .iter()
                    .enumerate()
                    .find_map(|(i, entry)| self.missing(items, entry, &format!("{at}[{i}]")))
            }
            _ => None,
        }
    }

    /// Whether an alternative is meant for a value of this type.
    pub(super) fn fits(&self, schema: &Value, value: &Value) -> bool {
        let kind = match value {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "integer",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        };
        match schema.get("type") {
            Some(Value::String(name)) => name == kind,
            Some(Value::Array(names)) => names.iter().any(|name| name == kind),
            _ => true,
        }
    }

    /// The conditions the schemas use: `required`, `properties` and `const`.
    pub(super) fn holds(&self, condition: &Value, value: &Value) -> bool {
        if condition
            .get("const")
            .is_some_and(|expected| expected != value)
        {
            return false;
        }
        let Some(fields) = value.as_object() else {
            return true;
        };
        rows(condition.get("required"))
            .filter_map(Value::as_str)
            .all(|key| fields.contains_key(key))
            && condition
                .get("properties")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
                .all(|(key, inner)| fields.get(key).is_none_or(|field| self.holds(inner, field)))
    }
}

fn rows(list: Option<&Value>) -> impl Iterator<Item = &Value> {
    list.and_then(Value::as_array).into_iter().flatten()
}
fn join(at: &str, key: &str) -> String {
    if at.is_empty() {
        key.to_owned()
    } else {
        format!("{at}.{key}")
    }
}
fn not_insisted_on(path: &str) -> bool {
    // Row numbers do not matter to the list.
    let mut plain = String::with_capacity(path.len());
    let mut in_row = false;
    for c in path.chars() {
        match c {
            '[' => in_row = true,
            ']' => in_row = false,
            _ if in_row => continue,
            _ => {}
        }
        plain.push(c);
    }
    NOT_INSISTED_ON.contains(&plain.as_str())
}
