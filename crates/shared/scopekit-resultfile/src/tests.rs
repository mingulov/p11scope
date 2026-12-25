//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/shared/scopekit-resultfile/src/lib.rs

use super::recovered_dir::recovery_parent_unusable;
use super::*;
use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt as _;

/// The shipped code, for the rules that only its text can show. `held_names.rs`
/// is left out: it looks at the names its caller gives, not the report's.
const PRODUCTION: &str = concat!(
    include_str!("lib.rs"),
    include_str!("atomic_file.rs"),
    include_str!("handover.rs"),
    include_str!("names.rs"),
    include_str!("private_stream.rs"),
    include_str!("recovered_dir.rs"),
    include_str!("recovery_save.rs"),
    include_str!("staging.rs"),
    include_str!("staging_faults.rs"),
    include_str!("trace_file.rs"),
    include_str!("trusted_dir.rs"),
);

/// [`PRODUCTION`] plus the tests that name the buffered sinks.
const WITH_TESTS: &str = concat!(
    include_str!("lib.rs"),
    include_str!("atomic_file.rs"),
    include_str!("handover.rs"),
    include_str!("names.rs"),
    include_str!("private_stream.rs"),
    include_str!("recovered_dir.rs"),
    include_str!("recovery_save.rs"),
    include_str!("staging.rs"),
    include_str!("staging_faults.rs"),
    include_str!("trace_file.rs"),
    include_str!("trusted_dir.rs"),
    include_str!("tests/part_001.rs"),
    include_str!("tests/part_002.rs"),
    include_str!("tests/part_003.rs"),
    include_str!("tests/part_004.rs"),
    include_str!("tests/part_005.rs"),
);

/// A program that is not the one the crate came from: every name must be its own.
#[derive(Debug)]
struct Tool;

impl Names for Tool {
    const PROGRAM: &'static str = "probe-tool";
    const OUTPUT_FLAG: &'static str = "-o";
    const OWNER_FLAG: &'static str = "--output-owner";
    const EXAMPLE_FILE: &'static str = "observed-profile.json";
    const STREAM_COMMAND: &'static str = "trace";

    fn warn(line: &str) {
        stderr_line(line);
    }
}

/// Written straight to the descriptor, past the harness capture.
fn stderr_line(line: &str) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr(), "{line}");
}
// The crate's generic items as `Tool` sees them; these names win over the glob.
type AtomicFile = super::AtomicFile<Tool>;
type RecoveryStaging = super::RecoveryStaging<Tool>;
type TraceFileWriter = super::TraceFileWriter<Tool>;

fn create_private_stream(path: &Path) -> Result<PrivateStream<Tool>, String> {
    super::create_private_stream(path)
}

fn create_private_stream_with(path: &Path, unnamed: bool) -> Result<PrivateStream<Tool>, String> {
    super::private_stream::create_private_stream_with(path, unnamed)
}

fn atomic_file_test_fixture(path: &Path) -> AtomicFile {
    super::atomic_file_test_fixture(path)
}

fn recovered_base_dir() -> PathBuf {
    super::recovered_base_dir::<Tool>()
}

fn recovered_production_base(euid: u32) -> PathBuf {
    super::recovered_dir::recovered_production_base::<Tool>(euid)
}

fn recovery_base_chain_with_tmpdir(
    base: &Path,
    tmpdir: Option<&OsStr>,
) -> Vec<(PathBuf, &'static str)> {
    super::recovered_dir::recovery_base_chain_with_tmpdir::<Tool>(base, tmpdir)
}

fn save_recovered_bytes(
    bytes: &[u8],
    dest: &Path,
    base: &Path,
) -> Result<PathBuf, RecoveryAttemptError> {
    super::recovery_save::save_recovered_bytes::<Tool>(bytes, dest, base)
}

fn save_capture_at(
    temp_file: &std::fs::File,
    dest: &Path,
    candidate: &Path,
) -> Result<PathBuf, RecoveryAttemptError> {
    super::recovery_save::save_capture_at::<Tool>(temp_file, dest, candidate)
}

fn check_link_source(
    source: &Path,
    identity: FileIdentity,
    final_path: &Path,
) -> Result<(), String> {
    super::handover::check_link_source::<Tool>(source, identity, final_path)
}

fn probe_handover(
    directory: &std::fs::File,
    target: (u32, u32),
    final_path: &Path,
) -> Result<(), String> {
    super::handover::probe_handover::<Tool>(directory, target, final_path)
}

fn owner_refusal_message(path: &Path, owner: u32, euid: u32) -> String {
    super::trusted_dir::owner_refusal_message::<Tool>(path, owner, euid)
}

fn open_directory_nofollow_walk(path: &Path) -> std::io::Result<std::fs::File> {
    super::trusted_dir::open_directory_nofollow_walk::<Tool>(path)
}

fn open_output_directory(path: &Path) -> Result<std::fs::File, String> {
    super::trusted_dir::open_output_directory::<Tool>(path)
}

fn open_output_directory_with(
    path: &Path,
    openat2: impl FnOnce(&Path) -> std::io::Result<std::fs::File>,
) -> Result<std::fs::File, String> {
    super::trusted_dir::open_output_directory_with::<Tool, _>(path, openat2)
}

fn save_stream_at(
    reader: &mut dyn std::io::Read,
    dest: &Path,
    candidate: &Path,
) -> Result<PathBuf, RecoveryAttemptError> {
    super::staging::save_stream_at::<Tool>(reader, dest, candidate)
}

fn save_over_chain(
    chain: &[(PathBuf, &'static str)],
    attempt: &mut dyn FnMut(&Path) -> Result<PathBuf, RecoveryAttemptError>,
) -> Result<PathBuf, RecoveryAttemptError> {
    super::staging::save_over_chain::<Tool>(chain, attempt)
}

fn finish_staging_over_chain(
    chain: &[(PathBuf, &'static str)],
    staging: RecoveryStaging,
    dest: &Path,
) -> Result<PathBuf, RecoveryAttemptError> {
    super::staging::finish_staging_over_chain(chain, staging, dest)
}

fn create_staging_over_chain(
    chain: &[(PathBuf, &'static str)],
    dest: &Path,
    cancelled: &dyn Fn() -> bool,
    fill: &mut dyn FnMut(&mut RecoveryStaging) -> Result<(), String>,
) -> Result<Option<RecoveryStaging>, RecoveryAttemptError> {
    super::create_staging_over_chain(chain, dest, cancelled, fill)
}

fn migrate_staging_over_chain(
    chain: &[(PathBuf, &'static str)],
    dest: &Path,
    cancelled: &dyn Fn() -> bool,
    journal: &mut RecoveryStaging,
    watermark: u64,
    record: &[u8],
) -> Result<Option<RecoveryStaging>, RecoveryAttemptError> {
    super::migrate_staging_over_chain(chain, dest, cancelled, journal, watermark, record)
}

fn save_serialized_report<T: ?Sized + serde::Serialize>(
    dest: &Path,
    report: &T,
) -> Result<PathBuf, RecoveryAttemptError> {
    super::save_serialized_report::<Tool, T>(dest, report)
}

fn with_trace_file_sink<T>(
    out: Option<(PathBuf, std::io::BufWriter<std::fs::File>)>,
    body: impl FnOnce(&mut Option<TraceFileWriter>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    super::with_trace_file_sink(out, body)
}

include!("tests/part_001.rs");
include!("tests/part_002.rs");
include!("tests/part_003.rs");
include!("tests/part_004.rs");
include!("tests/part_005.rs");
