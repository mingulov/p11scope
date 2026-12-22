//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Owned32-pair indexed physical entry-count gate. No semantic/API/104-slot claim.
//! Prebuilt-only, paired normal/default diagnostics; no recorder injection.
use super::*;
use crate::discovery::identity::self_mapped_file;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
include!("operator_diagnostics_wrap/part_001.rs");
include!("operator_diagnostics_wrap/part_002.rs");
include!("operator_diagnostics_wrap/part_003.rs");
include!("operator_diagnostics_wrap/part_004.rs");
include!("operator_diagnostics_wrap/part_005.rs");
include!("operator_diagnostics_wrap/part_006.rs");
include!("operator_diagnostics_wrap/part_007.rs");
include!("operator_diagnostics_wrap/part_008.rs");
include!("operator_diagnostics_wrap/part_009.rs");
include!("operator_diagnostics_wrap/part_010.rs");
include!("operator_diagnostics_wrap/part_011.rs");
