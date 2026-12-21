//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use std::process::Command;

#[path = "inventory_bpf_contracts/inventory_refusal.rs"]
mod refusal;
include!("inventory_bpf_contracts/part_001.rs");
include!("inventory_bpf_contracts/part_002.rs");
