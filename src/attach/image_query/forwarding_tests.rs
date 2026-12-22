//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/image_query.rs
//! Forwarding-seam tests: the recorded terminal completion, the
//! session audit/domain forwarders and the exact deadline budget.
use super::*;
use std::time::Duration;
include!("forwarding_tests/part_001.rs");
include!("forwarding_tests/part_002.rs");
