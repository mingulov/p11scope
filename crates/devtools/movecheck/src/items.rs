//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The `items` inventory: every item of one worktree file with kind, name,
//! line span, size, cfg, visibility and envelope chain, for cut planning.

use serde::{Deserialize, Serialize};

use crate::collect::{collect_file, show_chain};
use crate::{MoveError, read_source};

/// One inventory row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemsRow {
    /// Item kind word.
    pub kind: String,
    /// Item name.
    pub name: String,
    /// 1-based first line.
    pub start: usize,
    /// 1-based last line.
    pub end: usize,
    /// Size in lines (`end - start + 1`).
    pub lines: usize,
    /// Raw `#[cfg…]` / `#[cfg_attr…]` attributes, space-separated.
    pub cfg: String,
    /// Raw visibility as written (empty when private).
    pub vis: String,
    /// Rendered envelope chain.
    pub envelope: String,
}

/// List every item of the worktree file at `path`, in file order.
pub fn inventory(path: &std::path::Path) -> Result<Vec<ItemsRow>, MoveError> {
    let text = read_source(path)?;
    let rel = path.display().to_string();
    let collected = collect_file(&rel, &text)?;
    Ok(collected
        .items
        .iter()
        .map(|item| ItemsRow {
            kind: item.kind.word().to_owned(),
            name: item.name.clone(),
            start: item.line,
            end: item.end_line,
            lines: item.end_line.saturating_sub(item.line) + 1,
            cfg: item.attrs_cfg.join(" "),
            vis: item.vis_text.clone(),
            envelope: show_chain(&item.chain),
        })
        .collect())
}
