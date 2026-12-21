//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Owned, ignored live gates for the capture facade. Root BPF lane, run
//! serially through `scripts/run-privileged-lib-tests.sh`. Every caller is
//! an owned fixture process with an independent stdout ledger; every
//! endpoint comes through the real attach set (`absorb`) and the facade.

use super::super::activation::privileged_tests::{OwnedFixture, spawn_with_pid};
use super::*;
use crate::discovery::inventory_attach_set::tests as fx;
use crate::fixture_guard::DieWithParent as _;
use crate::plan::AdmissionPolicy;
use anyhow::ensure;
use std::time::Duration;
include!("privileged_tests/part_001.rs");
include!("privileged_tests/part_002.rs");
