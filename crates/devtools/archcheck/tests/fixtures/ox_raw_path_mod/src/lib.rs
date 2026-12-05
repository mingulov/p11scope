// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Raw `path` attribute spelling (GLM fix2 #4; rustc decides).

#[r#path = "inner.rs"]
pub mod inner;
