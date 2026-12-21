//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/dashboard.rs

use super::*;

/// Truncate to `width` display cells on a character boundary, marking
/// omitted content with `...`. Callers escape controls before layout.
pub(crate) fn truncate_cell(text: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    if text.width() <= width {
        return text.to_string();
    }
    let mark_width = TRUNCATION_MARK.width();
    if width <= mark_width {
        return TRUNCATION_MARK.chars().take(width).collect();
    }
    let mut kept = String::new();
    for ch in text.chars() {
        let previous = kept.len();
        kept.push(ch);
        if kept.width() > width - mark_width {
            kept.truncate(previous);
            break;
        }
    }
    kept.push_str(TRUNCATION_MARK);
    kept
}

/// Truncate a provider path to `width` display cells keeping the
/// distinguishing tail: long paths keep their tail at a `/` boundary
/// (`.../libc.so.6`) so distinct files stay distinct; a tail without
/// a `/` in range falls back to a char cut so long machine names
/// still fit. Fits already return unchanged. Mirrors the snapshot
/// gap path rule for width-bounded cells: the dashboard shows full
/// provider paths, and a truncated head would hide the file name the
/// row is about. Callers escape controls before layout.
pub(super) fn truncate_path_tail(text: &str, width: usize) -> String {
    if text.width() <= width {
        return text.to_string();
    }
    let mark_width = TRUNCATION_MARK.width();
    if width <= mark_width {
        return TRUNCATION_MARK.chars().take(width).collect();
    }
    // The longest tail (with the mark) that fits, by display cells.
    let budget = width - mark_width;
    let chars: Vec<char> = text.chars().collect();
    let mut tail_start = chars.len();
    let mut tail_width = 0;
    while tail_start > 0 {
        let cell = chars[tail_start - 1].width().unwrap_or(0);
        if tail_width + cell > budget {
            break;
        }
        tail_width += cell;
        tail_start -= 1;
    }
    // Prefer a `/` boundary so directory names read whole; a tail
    // without one keeps the char cut.
    let mut cut = tail_start;
    while cut < chars.len() && chars[cut] != '/' {
        cut += 1;
    }
    let shown: String = if cut < chars.len() {
        chars[cut..].iter().collect()
    } else {
        chars[tail_start..].iter().collect()
    };
    if shown.chars().count() >= 2 {
        return format!("{TRUNCATION_MARK}{shown}");
    }
    truncate_cell(text, width)
}
