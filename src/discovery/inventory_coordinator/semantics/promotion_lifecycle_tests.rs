//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator/semantics.rs

//! DR37 coordinator entries: pair liveness re-validates a taken
//! pair against the live registry, install consumes a
//! proof-gated lane plus pre-reserved capacity, and retire
//! disposes a genuinely completed domain before the joint owner
//! is replaced. The subset-shape precheck is pure (see the
//! lifecycle module); the baseline agreement reuses the tested
//! `matches_request`.
use super::*;
use crate::attach::BackendSelection;
use crate::attach::Scope;
use crate::attach::capture::NativeDomainId;
use crate::attach::inventory_semantics_tests::ProviderFixture;
include!("promotion_lifecycle_tests/part_001.rs");
include!("promotion_lifecycle_tests/part_002.rs");
include!("promotion_lifecycle_tests/part_003.rs");
