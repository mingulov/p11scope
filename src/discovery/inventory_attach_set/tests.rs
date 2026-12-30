//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_attach_set.rs

use super::*;
use crate::discovery::identity::ReconciledModule;
use crate::discovery::identity::test_fixture::real_scan_pin;
use crate::discovery::scan::{ScannedEntry, ScannedModule, ScannedTable};
use crate::plan::{self, AdmissionScope};
use crate::process::{MountNamespaceId, ProcessViewId};
use scopekit_procfs::maps::Device;
use std::path::{Path, PathBuf};
include!("tests/part_001.rs");
include!("tests/part_002.rs");
include!("tests/part_003.rs");
include!("tests/part_004.rs");
include!("tests/part_005.rs");
