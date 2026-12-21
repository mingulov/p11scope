//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

//! I4b Slice 1 regressions through the existing owner and candidate paths.
//! Scan results and native-image replies are scripted at those dependency
//! boundaries. Pinning, candidate construction, and claim ownership are real.

include!("inventory_claims_tests/part_001.rs");
include!("inventory_claims_tests/part_002.rs");
include!("inventory_claims_tests/part_003.rs");
