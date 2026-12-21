//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/setup.rs

use super::*;

#[derive(Clone, Copy)]
pub(in crate::inventory) enum InventoryRunScope {
    Pid(u32),
    System,
    Cgroup,
}

pub(in crate::inventory) enum InventorySelection {
    Operator(crate::cli::ScopeArg),
    #[cfg(test)]
    Retained {
        scope: Scope,
        numbering: crate::pidns::PidNumbering,
    },
}

impl From<crate::cli::ScopeArg> for InventorySelection {
    fn from(scope: crate::cli::ScopeArg) -> Self {
        Self::Operator(scope)
    }
}

impl From<InspectScope> for InventorySelection {
    fn from(scope: InspectScope) -> Self {
        Self::Operator(scope.into())
    }
}

impl From<InspectScope> for InventoryRunScope {
    fn from(scope: InspectScope) -> Self {
        match scope {
            InspectScope::Pid(pid) => Self::Pid(pid),
            InspectScope::System => Self::System,
        }
    }
}

impl From<InspectScope> for Scope {
    fn from(scope: InspectScope) -> Self {
        match scope {
            InspectScope::Pid(pid) => Self::Pid(pid),
            InspectScope::System => Self::System,
        }
    }
}

impl From<&Scope> for InventoryRunScope {
    fn from(scope: &Scope) -> Self {
        match scope {
            Scope::Pid(pid) => Self::Pid(*pid),
            Scope::System => Self::System,
            Scope::Cgroup { .. } => Self::Cgroup,
        }
    }
}

impl InventorySelection {
    pub(in crate::inventory) fn resolve(self) -> Result<(Scope, crate::pidns::PidNumbering)> {
        match self {
            Self::Operator(scope) => {
                let numbering = crate::pidns::numbering().clone();
                let scope = match scope {
                    crate::cli::ScopeArg::Pid(pid) => Scope::Pid(pid),
                    crate::cli::ScopeArg::System => Scope::System,
                    crate::cli::ScopeArg::Cgroup(path) => {
                        crate::pidns::require_inventory_cgroup_numbering(&numbering)?;
                        crate::scope::capture_cgroup(&path).map_err(|error| {
                            anyhow::anyhow!(
                                "{}",
                                crate::render::escape_controls(&format!("{error:#}"))
                            )
                        })?
                    }
                };
                Ok((scope, numbering))
            }
            #[cfg(test)]
            Self::Retained { scope, numbering } => {
                if !matches!(scope, Scope::Cgroup { .. }) {
                    anyhow::bail!("retained cgroup test input requires an explicit cgroup scope");
                }
                crate::pidns::require_inventory_cgroup_numbering(&numbering)?;
                Ok((scope, numbering))
            }
        }
    }
}
