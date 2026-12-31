//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/identity.rs

use crate::report_reasons::{
    MANIFEST_OBJECT_UNAVAILABLE, PHYSICAL_IDENTITY_AMBIGUITY, PREARM_OBJECT_UNAVAILABLE,
};
use scopekit_identity::file::allowlist::{InodeNumbers, inode_numbers, repeating_file_system};
use scopekit_identity::file::change::pin_of_fd;
use scopekit_identity::file::guard::pin_proof_assembly;
use scopekit_identity::file::map_files::{MAP_FILES_NAME_LEN, MapFilesDir, write_map_files_name};
use scopekit_identity::file::opened::tmpfs_repeating_kind;
use scopekit_procfs::mountinfo::{mount_super_options, mount_super_options_for_tmpfs_device};

/// Unmaps a test mapping on drop.
struct SelfMapping {
    base: *mut libc::c_void,
    len: usize,
}

impl Drop for SelfMapping {
    fn drop(&mut self) {
        // SAFETY: `base` is a live mapping of `len` bytes this test made.
        unsafe { libc::munmap(self.base, self.len) };
    }
}

include!("tests/part_001.rs");
include!("tests/part_002.rs");
include!("tests/part_003.rs");
include!("tests/part_004.rs");
include!("tests/part_005.rs");
include!("tests/part_006.rs");
include!("tests/part_007.rs");
include!("tests/part_008.rs");
include!("tests/part_009.rs");
include!("tests/part_010.rs");
include!("tests/part_011.rs");
include!("tests/part_012.rs");
include!("tests/part_013.rs");
include!("tests/part_014.rs");
include!("tests/part_015.rs");
include!("tests/part_026.rs");
include!("tests/part_027.rs");
include!("tests/part_016.rs");
include!("tests/part_017.rs");
include!("tests/part_018.rs");
include!("tests/part_019.rs");
include!("tests/part_020.rs");
include!("tests/part_021.rs");
include!("tests/part_022.rs");
include!("tests/part_023.rs");
include!("tests/part_024.rs");
include!("tests/part_025.rs");
include!("tests/one_file_identity_table.rs");
include!("tests/one_file_identity_table_static.rs");
include!("tests/one_file_identity_table_timed.rs");
include!("tests/one_kernel_file.rs");
include!("tests/one_file_late_answer.rs");

/// Shared-raw scrub, stale-claim site: a view that filed a raw and
/// then refused it, with a fresh peer sharing the raw, loses its own
/// claim on the object with its custody row. The peer keeps both.
mod refusal_shield;
