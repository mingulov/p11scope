// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root with `#[path]` on an inline module: answered
//! exactly (api_resolves_path_on_inline).

#[path = "thread_files"]
pub mod thread {
    #[path = "tls.rs"]
    pub mod local_data;
}
