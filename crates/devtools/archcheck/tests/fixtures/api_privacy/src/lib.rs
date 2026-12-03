// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root (api_respects_privacy_and_path_attr).

mod hidden;

#[path = "mapped/file.rs"]
pub mod exposed;
