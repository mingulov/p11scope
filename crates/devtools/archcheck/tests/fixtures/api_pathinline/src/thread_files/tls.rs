// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture `#[path]`-on-inline target: linked under
//! `thread::local_data` (api_resolves_path_on_inline).

pub fn secret() -> u32 {
    7
}
