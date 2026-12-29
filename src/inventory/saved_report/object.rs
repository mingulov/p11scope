//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Field-by-field reading of a bounded JSON tree. A refusal names the field
//! and never repeats what the file holds; unknown fields are not read.

use anyhow::{Context as _, Result, ensure};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

use super::types::Label;

/// A report records no p11scope version, so a part that is not there may have
/// been lost or never written: the refusal says both.
pub(super) fn missing_part(path: &str) -> String {
    format!(
        "{path}: missing required field (the report is damaged, or another p11scope version \
         wrote it; only reports of the current format are read)"
    )
}

pub(super) struct Object<'a> {
    pub(super) fields: &'a Map<String, Value>,
    pub(super) path: String,
}
impl<'a> Object<'a> {
    pub(super) fn new(value: &'a Value, path: impl Into<String>) -> Result<Self> {
        let path = path.into();
        let fields = value
            .as_object()
            .with_context(|| format!("{path}: expected object"))?;
        Ok(Self { fields, path })
    }
    pub(super) fn field(&self, key: &str) -> String {
        format!("{}.{key}", self.path)
    }
    pub(super) fn value(&self, key: &str) -> Result<&'a Value> {
        self.fields
            .get(key)
            .with_context(|| missing_part(&self.field(key)))
    }
    /// The rows of an array, each named by its position.
    pub(super) fn rows<T>(
        &self,
        key: &str,
        mut read: impl FnMut(Object<'a>) -> Result<T>,
    ) -> Result<Vec<T>> {
        let path = self.field(key);
        self.array(key)?
            .iter()
            .enumerate()
            .map(|(i, v)| Object::new(v, format!("{path}[{i}]")))
            .map(|row| row.and_then(&mut read))
            .collect()
    }
    /// An array that only some writers put there: absent reads as empty.
    pub(super) fn optional_rows<T>(
        &self,
        key: &str,
        read: impl FnMut(Object<'a>) -> Result<T>,
    ) -> Result<Vec<T>> {
        if self.fields.contains_key(key) {
            self.rows(key, read)
        } else {
            Ok(Vec::new())
        }
    }
    /// A field that may be absent; present, it has the right type.
    pub(super) fn optional<T>(
        &self,
        key: &str,
        read: impl FnOnce(&Self, &str) -> Result<T>,
    ) -> Result<Option<T>> {
        self.fields
            .contains_key(key)
            .then(|| read(self, key))
            .transpose()
    }
    /// A section p11scope versions: any version but the one it writes is
    /// refused by number.
    pub(super) fn version(&self, section: &str, supported: u8) -> Result<()> {
        let version = self.fields.get("version").and_then(Value::as_u64);
        ensure!(
            version == Some(supported.into()),
            "unsupported {section} section version: {}",
            version
                .map(|version| version.to_string())
                .unwrap_or_else(|| "missing".to_string())
        );
        Ok(())
    }
    pub(super) fn object(&self, key: &str) -> Result<Object<'a>> {
        Object::new(self.value(key)?, self.field(key))
    }
    /// A key that only some captures write: absent reads as nothing.
    pub(super) fn optional_object(&self, key: &str) -> Result<Option<Object<'a>>> {
        self.fields
            .get(key)
            .map(|v| Object::new(v, self.field(key)))
            .transpose()
    }
    pub(super) fn object_null(&self, key: &str) -> Result<Option<Object<'a>>> {
        if self.value(key)?.is_null() {
            Ok(None)
        } else {
            self.object(key).map(Some)
        }
    }
    pub(super) fn text(&self, key: &str) -> Result<String> {
        self.value(key)?
            .as_str()
            .map(str::to_owned)
            .with_context(|| format!("{}: expected string", self.field(key)))
    }
    pub(super) fn text_null(&self, key: &str) -> Result<Option<String>> {
        if self.value(key)?.is_null() {
            Ok(None)
        } else {
            self.text(key).map(Some)
        }
    }
    pub(super) fn uint(&self, key: &str) -> Result<u64> {
        self.value(key)?
            .as_u64()
            .with_context(|| format!("{}: expected u64", self.field(key)))
    }
    pub(super) fn uint32(&self, key: &str) -> Result<u32> {
        u32::try_from(self.uint(key)?).with_context(|| format!("{}: u32 overflow", self.field(key)))
    }
    pub(super) fn int(&self, key: &str) -> Result<i64> {
        self.value(key)?
            .as_i64()
            .with_context(|| format!("{}: expected i64", self.field(key)))
    }
    pub(super) fn uint_null(&self, key: &str) -> Result<Option<u64>> {
        if self.value(key)?.is_null() {
            Ok(None)
        } else {
            self.uint(key).map(Some)
        }
    }
    pub(super) fn boolean(&self, key: &str) -> Result<bool> {
        self.value(key)?
            .as_bool()
            .with_context(|| format!("{}: expected boolean", self.field(key)))
    }
    pub(super) fn bool_null(&self, key: &str) -> Result<Option<bool>> {
        if self.value(key)?.is_null() {
            Ok(None)
        } else {
            self.boolean(key).map(Some)
        }
    }
    pub(super) fn array(&self, key: &str) -> Result<&'a Vec<Value>> {
        self.value(key)?
            .as_array()
            .with_context(|| format!("{}: expected array", self.field(key)))
    }
    pub(super) fn strings(&self, key: &str) -> Result<Vec<String>> {
        self.array(key)?
            .iter()
            .enumerate()
            .map(|(i, v)| {
                v.as_str()
                    .map(str::to_owned)
                    .with_context(|| format!("{}[{i}]: expected string", self.field(key)))
            })
            .collect()
    }
    pub(super) fn label(&self, key: &str, known: &[&str]) -> Result<Label> {
        let raw = self.text(key)?;
        Ok(Label {
            known: known.contains(&raw.as_str()),
            raw,
        })
    }
    pub(super) fn label_null(&self, key: &str, known: &[&str]) -> Result<Option<Label>> {
        if self.value(key)?.is_null() {
            Ok(None)
        } else {
            self.label(key, known).map(Some)
        }
    }
    pub(super) fn optional_label(&self, key: &str, known: &[&str]) -> Result<Option<Label>> {
        if self.fields.contains_key(key) {
            self.label(key, known).map(Some)
        } else {
            Ok(None)
        }
    }
    pub(super) fn u64_map(&self, key: &str) -> Result<BTreeMap<String, u64>> {
        let o = self.object(key)?;
        o.u64_map_fields()
    }
    pub(super) fn u64_map_fields(&self) -> Result<BTreeMap<String, u64>> {
        self.fields
            .iter()
            .map(|(k, v)| {
                v.as_u64()
                    .map(|n| (k.clone(), n))
                    .with_context(|| format!("{}: expected u64 values", self.path))
            })
            .collect()
    }
}

/// A content digest as every saved report writes it, in lower case. Anything
/// else is damage: the file is refused, not read without the digest.
pub(super) fn sha256(object: &Object<'_>) -> Result<Option<String>> {
    object
        .text_null("sha256")?
        .map(|digest| {
            ensure!(
                digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
                "{}: expected 64 ASCII hex digits",
                object.field("sha256")
            );
            Ok(digest.to_ascii_lowercase())
        })
        .transpose()
}
