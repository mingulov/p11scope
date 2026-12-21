//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Owned Detailed lifecycle gates and their unprivileged fixture protocols.
//! Explicitly selected ignored gates fail on unavailable kernel support.

mod exec_tests;
include!("lifecycle_tests/part_001.rs");
include!("lifecycle_tests/part_002.rs");
