//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Stdio;
use std::time::{SystemTime, UNIX_EPOCH};
include!("receipt_build_subjects/part_001.rs");
include!("receipt_build_subjects/part_002.rs");
include!("receipt_build_subjects/part_003.rs");
include!("receipt_build_subjects/part_004.rs");
include!("receipt_build_subjects/part_005.rs");
include!("receipt_build_subjects/part_006.rs");
include!("receipt_build_subjects/part_007.rs");
include!("receipt_build_subjects/part_008.rs");
