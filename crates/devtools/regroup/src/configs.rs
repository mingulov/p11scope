//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The check-configurations file read by `apply` and `lift`
//! (`architecture/check-configs.toml` on the line; any path via `--configs`).
//! Unknown keys are rejected.
//!
//! ```toml
//! schema_version = 1
//!
//! [[config]]
//! name = "default"
//! args = []
//!
//! [[config]]
//! name = "no-default"
//! args = ["--no-default-features", "--features", "stub-object-attributes"]
//! ```

use std::path::Path;

use serde::Deserialize;

use crate::{RegroupError, read_text, spec::SCHEMA_VERSION};

/// The parsed configurations file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configs {
    /// Must be 1.
    pub schema_version: u32,
    /// The configurations to check, in run order.
    pub config: Vec<Config>,
}

/// One `cargo check` configuration.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Configuration name, used in reports.
    pub name: String,
    /// Extra arguments appended after `check --locked --all-targets`
    /// (e.g. feature flags, `--target`).
    #[serde(default)]
    pub args: Vec<String>,
}

/// Load and validate a configs file.
pub fn load(path: &Path) -> Result<Configs, RegroupError> {
    let text = read_text(path)?;
    let configs: Configs = toml::from_str(&text).map_err(|error| RegroupError::Schema {
        file: path.display().to_string(),
        message: format!("invalid configs TOML: {error}"),
    })?;
    if configs.schema_version != SCHEMA_VERSION {
        return Err(RegroupError::Schema {
            file: path.display().to_string(),
            message: format!(
                "schema_version is {}, want {SCHEMA_VERSION}",
                configs.schema_version
            ),
        });
    }
    if configs.config.is_empty() {
        return Err(RegroupError::Schema {
            file: path.display().to_string(),
            message: "no [[config]] rows".to_string(),
        });
    }
    for config in &configs.config {
        if config.name.is_empty() {
            return Err(RegroupError::Schema {
                file: path.display().to_string(),
                message: "config with an empty name".to_string(),
            });
        }
        for arg in &config.args {
            if arg.is_empty() {
                return Err(RegroupError::Schema {
                    file: path.display().to_string(),
                    message: format!("config `{}` has an empty arg", config.name),
                });
            }
        }
    }
    Ok(configs)
}

/// The single default configuration used when `--configs` is omitted.
pub fn default_configs() -> Configs {
    Configs {
        schema_version: SCHEMA_VERSION,
        config: vec![Config {
            name: "default".to_string(),
            args: Vec::new(),
        }],
    }
}
