//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/diff/input.rs

use super::*;

/// Default per-input bounds, also published in the diff help text: the
/// help line is built from these constants, never a hard-coded copy.
pub(crate) const DEFAULT_INPUT_BYTES: usize = 67_108_864;
pub(crate) const DEFAULT_INPUT_ROWS: usize = 250_000;
pub(crate) const DEFAULT_INPUT_STRING_BYTES: usize = 16_384;
pub(crate) const DEFAULT_INPUT_DEPTH: usize = 64;
pub(crate) const DEFAULT_INPUT_NODES: usize = 2_000_000;

#[derive(Debug, Clone, Copy)]
pub(crate) struct InputLimits {
    pub bytes: usize,
    pub rows: usize,
    pub string_bytes: usize,
    pub depth: usize,
    pub nodes: usize,
}
impl Default for InputLimits {
    fn default() -> Self {
        Self {
            bytes: DEFAULT_INPUT_BYTES,
            rows: DEFAULT_INPUT_ROWS,
            string_bytes: DEFAULT_INPUT_STRING_BYTES,
            depth: DEFAULT_INPUT_DEPTH,
            nodes: DEFAULT_INPUT_NODES,
        }
    }
}

pub(in crate::inventory_diff) fn read_snapshot(path: &Path) -> Result<LoadedSnapshot> {
    read_with_limits(path, InputLimits::default())
}
pub(in crate::inventory_diff) fn read_with_limits(
    path: &Path,
    limits: InputLimits,
) -> Result<LoadedSnapshot> {
    let (value, source) = read_bounded_value(path, limits)?;
    let context = || {
        format!(
            "inventory input {}",
            crate::render::escape_controls(&path.to_string_lossy())
        )
    };
    let snapshot =
        convert_snapshot(&value, limits).map_err(|e| anyhow::anyhow!("{}: {e:#}", context()))?;
    Ok(LoadedSnapshot { snapshot, source })
}
/// Bounded read shared by the offline readers: a regular file only,
/// opened nonblocking before a FIFO could hang, parsed under `limits`.
/// The caller converts the returned temporary JSON tree and releases it.
pub(crate) fn read_bounded_value(path: &Path, limits: InputLimits) -> Result<(Value, File)> {
    let context = || {
        format!(
            "inventory input {}",
            crate::render::escape_controls(&path.to_string_lossy())
        )
    };
    // O_NONBLOCK is set before opening, not after a FIFO could already hang.
    let mut source = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .with_context(context)?;
    ensure!(
        source
            .metadata()
            .with_context(context)?
            .file_type()
            .is_file(),
        "{}: expected regular file",
        context()
    );
    let bytes = read_bounded(&mut source, limits.bytes)
        .map_err(|e| anyhow::anyhow!("{}: {e:#}", context()))?;
    let value =
        parse_bounded_value(&bytes, limits).map_err(|e| anyhow::anyhow!("{}: {e:#}", context()))?;
    Ok((value, source))
}
/// The converted row arrays of a `p11scope/inventory/v1` document under
/// the one shared per-input row bound. Both offline readers (diff and
/// cbom) refuse above the same count, so a file one of them reads is
/// never refused by the other for its size. The count covers every row
/// array p11scope itself writes — callers, modules, edges, instances,
/// semantic edges, gaps, nested mechanism rows, folded aggregates and
/// the key and provider sections — while unknown additive subtrees stay
/// bounded by the parse, never converted. Each reader's row strictness
/// stays its own: diff refuses malformed rows, cbom counts them as
/// unknowns. Genuine files stay under the bound through the capture's
/// own per-section caps (instances and semantic edges saturate at a few
/// thousand rows each).
pub(crate) fn count_inventory_rows(value: &Value, limits: InputLimits) -> Result<()> {
    let mut rows = 0usize;
    let mut add = |count: usize| -> Result<()> {
        rows = rows
            .checked_add(count)
            .context("inventory row limit overflow")?;
        Ok(())
    };
    for key in [
        "callers",
        "modules",
        "edges",
        "instances",
        "semantic_edges",
        "gaps",
    ] {
        add(value
            .get(key)
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0))?;
    }
    for edge in value
        .get("edges")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .chain(
            value
                .get("semantic_edges")
                .and_then(Value::as_array)
                .into_iter()
                .flatten(),
        )
    {
        add(edge
            .get("mechanisms")
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0))?;
    }
    // Folded rows convert like live rows, so they count the same way.
    for module in value
        .get("modules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(departed) = module.get("departed_use") else {
            continue;
        };
        for key in ["identities", "mechanisms", "folded_instances"] {
            add(departed
                .get(key)
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0))?;
        }
    }
    if let Some(section) = value.get("object_observations") {
        for key in [
            "sessions",
            "objects",
            "key_operations",
            "unknown_key_operations",
        ] {
            add(section
                .get(key)
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0))?;
        }
    }
    if let Some(section) = value.get("provider_observations") {
        for key in ["tokens", "mechanisms"] {
            add(section
                .get(key)
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0))?;
        }
    }
    ensure!(
        rows <= limits.rows,
        "inventory row limit exceeded ({})",
        limits.rows
    );
    Ok(())
}

pub(in crate::inventory_diff) fn read_bounded(source: impl Read, limit: usize) -> Result<Vec<u8>> {
    let maximum = u64::try_from(limit)?
        .checked_add(1)
        .context("byte limit overflow")?;
    let mut bytes = Vec::new();
    source
        .take(maximum)
        .read_to_end(&mut bytes)
        .context("reading inventory bytes")?;
    ensure!(
        bytes.len() <= limit,
        "inventory byte limit exceeded ({limit})"
    );
    Ok(bytes)
}
pub(in crate::inventory_diff) fn parse_snapshot(bytes: &[u8]) -> Result<Snapshot> {
    parse_with_limits(bytes, InputLimits::default())
}
pub(in crate::inventory_diff) fn parse_with_limits(
    bytes: &[u8],
    limits: InputLimits,
) -> Result<Snapshot> {
    let value = parse_bounded_value(bytes, limits)?;
    // The bounded temporary JSON tree is released once conversion returns.
    convert_snapshot(&value, limits)
}
/// Bounded JSON parse shared by the offline readers: byte, depth,
/// string and node limits apply together, with no trailing input.
pub(crate) fn parse_bounded_value(bytes: &[u8], limits: InputLimits) -> Result<Value> {
    ensure!(
        bytes.len() <= limits.bytes,
        "inventory byte limit exceeded ({})",
        limits.bytes
    );
    let mut budget = ParseBudget { limits, nodes: 0 };
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = JsonSeed {
        budget: &mut budget,
        depth: 1,
    }
    .deserialize(&mut deserializer)
    .map_err(|e| anyhow::anyhow!("inventory JSON: {e}"))?;
    deserializer
        .end()
        .map_err(|e| anyhow::anyhow!("inventory JSON trailing input: {e}"))?;
    Ok(value)
}

/// RUSTSEC-2026-0650 probe: nested `$serde_json::private::RawValue`
/// wrappers shaped like the advisory's proof of concept (about
/// 1.7 MiB at 400 layers). The advisory's stack overflow needs
/// serde_json's `raw_value` feature — the marker arm re-parses the
/// string content with a fresh depth budget — and this workspace
/// does not enable it, so here the marker is an inert object key
/// and the payload parses as an ordinary object on the raw-`Value`
/// readers. Every offline reader must still refuse it with a typed
/// error instead of crashing: the bounded readers via their own
/// limits, the manifest readers via the schema gate.
#[cfg(test)]
pub(crate) fn rustsec_2026_0650_probe(layers: usize) -> String {
    let mut nested = String::from("1");
    for _ in 0..layers {
        let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    nested
}

pub(super) struct ParseBudget {
    pub(super) limits: InputLimits,
    pub(super) nodes: usize,
}
impl ParseBudget {
    pub(super) fn node<E: de::Error>(&mut self) -> std::result::Result<(), E> {
        if self.nodes >= self.limits.nodes {
            return Err(E::custom("inventory node limit exceeded"));
        }
        self.nodes += 1;
        Ok(())
    }
    pub(super) fn string<E: de::Error>(&self, value: &str) -> std::result::Result<(), E> {
        if value.len() > self.limits.string_bytes {
            return Err(E::custom("inventory string limit exceeded"));
        }
        Ok(())
    }
}
pub(super) struct JsonSeed<'a> {
    pub(super) budget: &'a mut ParseBudget,
    pub(super) depth: usize,
}
impl<'de> DeserializeSeed<'de> for JsonSeed<'_> {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Value, D::Error> {
        if self.depth > self.budget.limits.depth {
            return Err(de::Error::custom("inventory depth limit exceeded"));
        }
        self.budget.node()?;
        deserializer.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for JsonSeed<'_> {
    type Value = Value;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("bounded JSON value")
    }
    fn visit_bool<E: de::Error>(self, value: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(value))
    }
    fn visit_i64<E: de::Error>(self, value: i64) -> std::result::Result<Value, E> {
        Ok(Value::Number(value.into()))
    }
    fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Value, E> {
        Ok(Value::Number(value.into()))
    }
    fn visit_f64<E: de::Error>(self, value: f64) -> std::result::Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("invalid JSON number"))
    }
    fn visit_unit<E: de::Error>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Value, E> {
        self.budget.string(value)?;
        Ok(Value::String(value.to_owned()))
    }
    fn visit_string<E: de::Error>(self, value: String) -> std::result::Result<Value, E> {
        self.budget.string(&value)?;
        Ok(Value::String(value))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> std::result::Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(JsonSeed {
            budget: self.budget,
            depth: self.depth + 1,
        })? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut object: A) -> std::result::Result<Value, A::Error> {
        let mut values = Map::new();
        while let Some(key) = object.next_key_seed(KeySeed {
            budget: self.budget,
        })? {
            if values.contains_key(&key) {
                return Err(de::Error::custom("inventory duplicate key"));
            }
            let value = object.next_value_seed(JsonSeed {
                budget: self.budget,
                depth: self.depth + 1,
            })?;
            values.insert(key, value);
        }
        Ok(Value::Object(values))
    }
}
pub(super) struct KeySeed<'a> {
    pub(super) budget: &'a mut ParseBudget,
}
impl<'de> DeserializeSeed<'de> for KeySeed<'_> {
    type Value = String;
    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<String, D::Error> {
        self.budget.node()?;
        deserializer.deserialize_str(self)
    }
}
impl<'de> Visitor<'de> for KeySeed<'_> {
    type Value = String;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("bounded JSON key")
    }
    fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<String, E> {
        self.budget.string(value)?;
        Ok(value.to_owned())
    }
    fn visit_string<E: de::Error>(self, value: String) -> std::result::Result<String, E> {
        self.budget.string(&value)?;
        Ok(value)
    }
}
