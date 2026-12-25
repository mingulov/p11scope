//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/shared/scopekit-resultfile/src/lib.rs

use super::handover::{check_final_name, openat_profile};
use super::trusted_dir::validate_trusted_directory;
use super::*;

/// Retains an owned private test directory directly, so transport tests can
/// exercise real AtomicFile publication even on a sandbox whose `/` has an
/// untrusted mapped owner. Production callers always use `AtomicFile::create`.
pub fn atomic_file_test_fixture<N: Names>(path: &Path) -> AtomicFile<N> {
    let directory_path = path.parent().unwrap();
    let directory = std::fs::File::open(directory_path).unwrap();
    validate_trusted_directory::<N>(&directory, directory_path).unwrap();
    let final_name = c_name(path.file_name().unwrap(), "test output name").unwrap();
    check_final_name::<N>(&directory, &final_name, path).unwrap();
    let temp_name = CString::new(format!(
        ".{}.{}.fixture.tmp",
        N::PROGRAM,
        std::process::id()
    ))
    .unwrap();
    let temp_file = openat_profile(&directory, &temp_name).unwrap();
    let identity = FileIdentity::from_metadata(&temp_file.metadata().unwrap());
    AtomicFile {
        names: PhantomData,
        directory,
        temp_file,
        temp_name,
        final_name,
        final_path: path.to_path_buf(),
        identity,
        owner: unsafe { libc::geteuid() },
        handover: None,
        cleanup: true,
        fail_sync_with: None,
        fail_write_with: None,
        fail_write_after: None,
    }
}

pub fn atomic_file_test_fixture_read_only<N: Names>(output: &mut AtomicFile<N>) {
    let temporary = output
        .final_path
        .parent()
        .unwrap()
        .join(output.temp_name.to_str().unwrap());
    output.temp_file = std::fs::File::open(temporary).unwrap();
}
