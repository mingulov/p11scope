//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The profile document, as far as the CBOM takes it. A part may be absent;
//! one that is there has the right type, or the file is refused.

use anyhow::{Context as _, Result};
use serde_json::Value;

use super::object::{Object, sha256};
use super::types::{ProfileMechanism, ProfileModule, SavedProfile};

pub(super) fn convert(value: &Value) -> Result<SavedProfile> {
    let root = Object::new(value, "root")?;
    let capture = root.optional_object("capture")?;
    let mut out = SavedProfile {
        scope: None,
        start: None,
        end: None,
        modules: Vec::new(),
        completeness: None,
        mechanisms: Vec::new(),
    };
    if let Some(capture) = &capture {
        // Only the declared values are provenance; anything else is unknown
        // and never copied through.
        out.scope = capture
            .fields
            .get("scope")
            .and_then(Value::as_str)
            .filter(|scope| matches!(*scope, "pid" | "cgroup" | "system"))
            .map(str::to_owned);
        out.start = capture.optional("start", Object::text)?;
        out.end = capture.optional("end", Object::text)?;
        out.modules = capture.optional_rows("modules", |module| module_row(&module))?;
    }
    if let Some(evidence) = root.optional_object("evidence")? {
        out.completeness = evidence.optional("completeness", Object::text)?;
    }
    out.mechanisms = root.optional_rows("mechanisms", |row| {
        Ok(ProfileMechanism {
            mechanism: row.uint("mechanism")?,
            name: row.optional("name", Object::text_null)?.flatten(),
            calls: row.uint("calls")?,
            errors: row.uint("errors")?,
            ops: row.optional("ops", Object::strings)?.unwrap_or_default(),
            by_module: row.optional_rows("by_module", |share| {
                Ok((
                    share.fields.get("module").map(Value::to_string),
                    share.uint("calls")?,
                ))
            })?,
        })
    })?;
    Ok(out)
}

fn module_row(module: &Object<'_>) -> Result<ProfileModule> {
    let dev = module
        .optional("dev", Object::array)?
        .map(|dev| {
            let part = |i: usize| {
                dev.get(i)
                    .and_then(Value::as_u64)
                    .with_context(|| format!("{}: expected [major, minor]", module.field("dev")))
            };
            Ok::<_, anyhow::Error>((part(0)?, part(1)?))
        })
        .transpose()?;
    Ok(ProfileModule {
        path: module.optional("path", Object::text_null)?.flatten(),
        // Null when the capture never pinned the object.
        sha256: if module.fields.contains_key("sha256") {
            sha256(module)?
        } else {
            None
        },
        build_id: module.optional("build_id", Object::text_null)?.flatten(),
        dev,
        ino: module.optional("ino", Object::uint)?,
    })
}
