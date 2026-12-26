//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Function tables that the linker put into the executable mapping.
use super::super::*;
use std::io::BufRead as _;
use std::process::{Child, Command, Stdio};

const ONE_MAPPING: &str = "-Wl,-z,noseparate-code";
const TWO_MAPPINGS: &str = "-Wl,-z,separate-code";

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn build(dir: &Path, name: &str, arguments: &[&str]) -> PathBuf {
    let path = dir.join(name);
    let built = Command::new("cc")
        .args(["-O1", "-o"])
        .arg(&path)
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/table-in-code.c"
        ))
        .args(arguments)
        .arg("-ldl")
        .status()
        .unwrap();
    assert!(built.success(), "{name}: {built}");
    path
}

fn start(program: &Path, library: Option<&Path>) -> Running {
    let mut child = Command::new(program)
        .args(library)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let output = child.stdout.as_mut().unwrap();
    std::io::BufReader::new(output)
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line, "ready\n");
    Running(child)
}

/// Whether the file is mapped in such a way that its first page is executable.
fn starts_with_code(process: &Running, file: &Path) -> bool {
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", process.0.id())).unwrap();
    (maps.lines())
        .filter(|line| line.ends_with(file.to_str().unwrap()))
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .any(|fields| fields[1] == "r-xp" && fields[2] == "00000000")
}

fn scan(process: &Running, hints: &[PathBuf]) -> (Vec<ScannedModule>, Vec<Skipped>) {
    let hooks = HookRegistry::builtin();
    let pid = process.0.id();
    let request = ScanRequest {
        pid,
        hints,
        hooks: &hooks,
    };
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
    let outcome = scan_process_view(&request, &view, &mut CaptureWorkBudget::default()).unwrap();
    (outcome.modules().to_vec(), outcome.skipped().to_vec())
}

fn assert_found(process: &Running, file: &Path, hints: &[PathBuf]) {
    let (modules, skipped) = scan(process, hints);
    let module = (modules.iter())
        .find(|module| Path::new(&module.path) == file)
        .unwrap_or_else(|| panic!("not scanned: {skipped:?}"));
    assert_eq!(module.tables.len(), 1, "{skipped:?}");
    assert_eq!(module.tables[0].entries.len(), 68);
    assert!(module.tables_scan_finished, "{skipped:?}");
    let rows = skipped
        .iter()
        .filter(|skip| Path::new(&skip.subject) == file);
    assert_eq!(rows.count(), 0, "{skipped:?}");
}

#[test]
fn a_fixed_address_program_keeps_its_table_beside_its_code() {
    let dir = tempfile::tempdir().unwrap();
    for (layout, in_code) in [(ONE_MAPPING, true), (TWO_MAPPINGS, false)] {
        // Named, it needs no export. Without a name the export leads to it.
        let hidden = build(dir.path(), "hidden", &["-no-pie", "-fno-pie", layout]);
        let process = start(&hidden, None);
        assert_eq!(starts_with_code(&process, &hidden), in_code);
        assert_found(&process, &hidden, std::slice::from_ref(&hidden));
        drop(process);
        let exports = ["-no-pie", "-fno-pie", "-rdynamic", layout];
        let exporting = build(dir.path(), "exporting", &exports);
        assert_found(&start(&exporting, None), &exporting, &[]);
    }
}

#[test]
fn a_library_whose_code_is_relocated_can_keep_its_table_there() {
    let dir = tempfile::tempdir().unwrap();
    let program = build(dir.path(), "program", &["-pie", "-fPIE", TWO_MAPPINGS]);
    let shared = ["-shared", "-fPIC", "-Wl,-z,notext", ONE_MAPPING];
    let library = build(dir.path(), "library.so", &shared);
    let process = start(&program, Some(&library));
    assert!(starts_with_code(&process, &library));
    assert_found(&process, &library, std::slice::from_ref(&library));
}
