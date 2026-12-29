//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The sections of an inventory that only the CBOM shows. They are read as
//! strictly as the rest, so that `diff` and `cbom` accept the same files. Only
//! `provider_observations` may be absent: it is written when it has content.

use anyhow::{Result, bail, ensure};
use serde_json::Value;
use std::collections::BTreeSet;

use super::inventory::{Ids, mechanisms};
use super::object::Object;
use super::types::{
    Established, EstablishedSource, Instance, KeyObjectRow, MechanismLimitRow, ObjectSection,
    ProviderInfo, ProviderRows, SemanticEdge, TokenRow,
};
use crate::inventory_provider_info::PROVIDER_OBSERVATIONS_VERSION;
use crate::key_operation_projection::OBSERVATIONS_VERSION;

pub(super) struct Sections {
    pub semantic_edges: Vec<SemanticEdge>,
    pub instances: Vec<Instance>,
    pub objects: ObjectSection,
    pub provider_rows: Option<ProviderRows>,
}

pub(super) fn provider_info(module: &Object<'_>) -> Result<Option<ProviderInfo>> {
    let Some(info) = module.optional_object("provider_info")? else {
        return Ok(None);
    };
    Ok(Some(ProviderInfo {
        manufacturer: info.text_null("manufacturer")?,
        library_major: info.uint("library_major")?,
        library_minor: info.uint("library_minor")?,
    }))
}

pub(super) fn read(root: &Object<'_>, ids: &Ids<'_>) -> Result<Sections> {
    Ok(Sections {
        semantic_edges: root.rows("semantic_edges", |edge| {
            Ok(SemanticEdge {
                caller: ids.caller(&edge)?,
                module: ids.module(&edge)?,
                mechanisms: mechanisms(&edge)?,
            })
        })?,
        instances: root.rows("instances", |row| {
            Ok(Instance {
                id: row.text("id")?,
                caller: ids.caller(&row)?,
                module: ids.module(&row)?,
            })
        })?,
        objects: objects(&root.object("object_observations")?)?,
        provider_rows: root
            .optional_object("provider_observations")?
            .map(|section| provider_rows(&section, ids))
            .transpose()?,
    })
}

fn provider_rows(section: &Object<'_>, ids: &Ids<'_>) -> Result<ProviderRows> {
    section.version("provider_observations", PROVIDER_OBSERVATIONS_VERSION)?;
    Ok(ProviderRows {
        tokens: section.rows("tokens", |row| {
            // The token is the caller's: the reference has to hold.
            ids.caller(&row)?;
            Ok(TokenRow {
                module: ids.module(&row)?,
                slot: row.uint("slot")?,
                manufacturer: row.text_null("manufacturer")?,
                model: row.text_null("model")?,
                hardware: (row.uint("hardware_major")?, row.uint("hardware_minor")?),
                firmware: (row.uint("firmware_major")?, row.uint("firmware_minor")?),
                flags: row.uint("flags")?,
                pin_min_len: row.uint("pin_min_len")?,
                pin_max_len: row.uint("pin_max_len")?,
            })
        })?,
        mechanisms: section.rows("mechanisms", |row| {
            Ok(MechanismLimitRow {
                module: ids.module(&row)?,
                caller: ids.caller(&row)?,
                slot: row.uint("slot")?,
                mechanism: row.uint("mechanism")?,
                min_key_size: row.uint("min_key_size")?,
                max_key_size: row.uint("max_key_size")?,
                flags: row.uint("flags")?,
            })
        })?,
    })
}

fn objects(section: &Object<'_>) -> Result<ObjectSection> {
    section.version("object_observations", OBSERVATIONS_VERSION)?;
    let mut ids = BTreeSet::new();
    let rows = section.rows("objects", |row| {
        let object = row.uint("object")?;
        ensure!(ids.insert(object), "{}: duplicate object id", row.path);
        let block = row.object("established")?;
        Ok(KeyObjectRow {
            object,
            label: row.text_null("label")?,
            creation: row.text_null("creation")?,
            successful_key_references: row.uint("successful_key_references")?,
            class: slot(&block, "class", Object::uint)?,
            key_type: slot(&block, "key_type", Object::uint)?,
            modulus_bits: slot(&block, "modulus_bits", Object::uint)?,
            value_len: slot(&block, "value_len", Object::uint)?,
            ec_params: slot(&block, "ec_params", Object::text)?,
            token: slot(&block, "token", Object::uint)?,
        })
    })?;
    Ok(ObjectSection {
        status: section.text("status")?,
        reason: section.text_null("reason")?,
        key_operations: section.rows("key_operations", |row| {
            let object = row.uint("object")?;
            ensure!(
                ids.contains(&object),
                "{}: dangling reference",
                row.field("object")
            );
            Ok((object, row.text("instance")?))
        })?,
        objects: rows,
    })
}

/// An established slot with a value and the source it came from. Query
/// answers and creation successes qualify alike; a value without a known
/// source is damage.
fn slot<'a, T>(
    block: &Object<'a>,
    name: &str,
    read: impl FnOnce(&Object<'a>, &str) -> Result<T>,
) -> Result<Option<Established<T>>> {
    let field = block.object(name)?;
    if field.text("status")? != "value" {
        return Ok(None);
    }
    let source = match field.fields.get("source").and_then(Value::as_str) {
        Some("query") => EstablishedSource::Query,
        Some("creation_success") => EstablishedSource::CreationSuccess,
        _ => bail!("object_observations: established {name} value has no known source"),
    };
    Ok(Some(Established {
        value: read(&field, "value")?,
        source,
    }))
}
