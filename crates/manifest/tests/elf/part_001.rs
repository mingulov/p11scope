use p11scope_manifest::elf::{
    ElfAbi, ElfSnapshot, RawScanElfFacts, entry_file_offset, exports_matching,
    exports_matching_bounded, needed_libraries, read_export_facts, read_export_facts_bounded,
    read_raw_scan_facts_bounded, read_raw_scan_facts_bounded_with_reader, read_table_bounds_with,
    symbol_file_offset, symbol_file_offset_bounded, table_bounds_from_header,
};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

/// One open's proof under a fresh meter (the spend is tallied, unused).
fn metered<R>(proof: impl FnOnce(&mut p11scope_manifest::elf::ProofMeter) -> R) -> R {
    p11scope_manifest::elf::ProofMeter::tallied(proof).0
}
