//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Task 1.5: publication-driven admission — heap wrappers + backend
//! forwarding (option A). Nine cases asserting exact target sets +
//! workload counts against the owned multi-wrapper fixture (plus the
//! legacy-static fixture for case 9):
//!
//! 1. `no_active_wrappers_admits_only_templates_and_published_legacy`
//! 2. `holes_admit_index_17_despite_free_0_to_3`
//! 3. `five_active_wrappers_admit_all_closure_sets`
//! 4. `two_processes_union_indices_of_one_inode`
//! 5. `direct_backend_forwarding_admits_cross_object_targets`
//! 6. `reuse_during_capture_retains_history_and_costs_exactly`
//! 7. `pre_capture_publication_stays_unresolved`
//! 8. `unknown_build_admits_by_publication_without_layout`
//! 9. `legacy_static_table_scan_manifest_and_live`
//!
//! Each case drives real factory calls in a live child (the `stage` REPL
//! or `lshold`), builds the discovery records a probe would capture from
//! the child's own printed bytes, feeds them through a real scan +
//! scripted live drain, and asserts the exact admitted slot set, table
//! inventory with provenance, budget cardinality, and oracle workload
//! coverage. Cases 7 and 9 are guards that also pass pre-fix (honest
//! refusal must survive the fix); the rest fail until heap-wrapper
//! lowering lands.
//!
//! Task 1.6 appends the broad-admission experiment cases, reusing the same
//! stage driver and oracles:
//!
//! 10. `broad_fixed_pool_admits_all_validated_templates`
//! 11. `broad_stripped_build_adds_nothing_beyond_selected`
//! 12. `broad_refuses_whole_when_validated_set_exceeds_budget`
//!
//! Package F (SYSPLAN generalizing passive publication) appends the
//! `C_GetInterface` equivalence matrix, reusing the same stage driver with
//! three new commands (`G` drives `C_GetInterface`, `V` rewrites a live
//! wrapper's version word, `M` rewrites one live entry):
//!
//! 13. `f_e08_named_gi_heap_matches_list_element` (+ stripped leg)
//! 14. `f_e08_forwarded_gi_keeps_distinct_endpoint_owners`
//! 15. `f_e08_null_default_and_failure_request_matrix`
//! 16. `f_e08_version_shape_matrix`
//! 17. `f_e13_first_call_gap_and_precapture_boundary`
//! 18. `f_e15_partial_tables_retain_valid_targets`
//! 19. `f_e15_forged_exact_name_stays_count_only`
//! 20. `f_e21_gi_public_output_carries_no_raw_pointers`
//!
//! Equivalent factory forms retain the same observed count-only endpoint set.
//! Partial reads and unusable entries disclose the coverage actually obtained. Selection authority guards stay intact: the
//! `C_GetInterface` tuple/claim path is unchanged, and publication lowers
//! through the shared bounded ownership-validation path.
use super::session_fixture::ScriptedSession;
use super::*;
use crate::discovery::identity::{ManifestStaleReason, pin_manifest_objects_deferred};
use crate::fixture_guard::DieWithParent as _;
use p11scope_ebpf_common::{
    DISCOVERY_INTERFACES, DISCOVERY_KIND_FUNCTION_LIST_RETURN,
    DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN, DISCOVERY_KIND_INTERFACE_RETURN,
    DISCOVERY_NAME_EXACT_STANDARD, DISCOVERY_NAME_NA, DISCOVERY_NAME_NULL, DISCOVERY_NAME_OTHER,
    DISCOVERY_VERSION_NULL, DISCOVERY_VERSION_OTHER, DISCOVERY_VERSION_V2_40,
    DISCOVERY_VERSION_V3_0, DISCOVERY_VERSION_V3_1, DISCOVERY_VERSION_V3_2, valid_discovery_record,
};
use p11scope_manifest::identity::{IdentityKind, ObjectIdentity};
use p11scope_manifest::manifest::{
    Acquisition, FunctionRecord, ObjectRecord, ProvenanceObject, Resolution, SCHEMA, SurfaceRecord,
    SurfaceSource, Version, WalkOutcome,
};
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

const EX_ORDS: [u32; 6] = [0, 5, 13, 18, 43, 44];
const EX_NAMES: [&str; 6] = [
    "C_Initialize",
    "C_GetSlotList",
    "C_OpenSession",
    "C_Login",
    "C_Sign",
    "C_SignUpdate",
];

fn ex_ord(func: &str) -> u32 {
    EX_NAMES
        .iter()
        .position(|name| *name == func)
        .map(|pos| EX_ORDS[pos])
        .unwrap_or_else(|| panic!("unknown exercised func {func}"))
}

/// Fixture members shared by every publication test, built once.
#[derive(Clone)]
struct PubBuild {
    backend: PathBuf,
    provider: PathBuf,
    stripped: PathBuf,
    workload: PathBuf,
    ls_provider: PathBuf,
    lshold: PathBuf,
}

fn pub_build() -> PubBuild {
    static LOCK: Mutex<()> = Mutex::new(());
    static DONE: OnceLock<PubBuild> = OnceLock::new();
    let _guard = LOCK.lock().unwrap();
    DONE.get_or_init(|| {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/multi-wrapper");
        let legacy = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/legacy-static");
        let base =
            std::option_env!("CARGO_TARGET_TMPDIR").map_or_else(std::env::temp_dir, PathBuf::from);
        let dir = base.join(format!("pub15-shared-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ls_dir = dir.join("ls");
        std::fs::create_dir_all(&ls_dir).unwrap();
        let backend = dir.join("backend.so");
        let provider = dir.join("provider.so");
        let stripped = dir.join("provider-stripped.so");
        let workload = dir.join("workload");
        let ls_provider = ls_dir.join("provider.so");
        let lshold = ls_dir.join("lshold");
        let common = ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIC"];
        let mut shared: Vec<std::ffi::OsString> =
            common.iter().map(std::ffi::OsString::from).collect();
        shared.extend(["-shared".into(), "-Wl,-z,defs".into(), "-o".into()]);
        let mut args = shared.clone();
        args.extend([backend.clone().into(), fixture.join("backend.c").into()]);
        pub_gcc(&args);
        let mut args = shared.clone();
        args.extend([
            provider.clone().into(),
            fixture.join("provider.c").into(),
            backend.clone().into(),
        ]);
        pub_gcc(&args);
        let mut args = shared.clone();
        args.push("-DSTRIPPED_VARIANT=1".into());
        args.extend([
            stripped.clone().into(),
            fixture.join("provider.c").into(),
            backend.clone().into(),
        ]);
        // Same detail as the oracle build: the define must precede the
        // output flag group, so splice it right after the -fPIC prefix.
        let mut ordered: Vec<std::ffi::OsString> =
            common.iter().map(std::ffi::OsString::from).collect();
        ordered.push("-DSTRIPPED_VARIANT=1".into());
        ordered.extend(["-shared".into(), "-Wl,-z,defs".into(), "-o".into()]);
        ordered.extend([
            stripped.clone().into(),
            fixture.join("provider.c").into(),
            backend.clone().into(),
        ]);
        let _ = args;
        pub_gcc(&ordered);
        let output = Command::new("strip")
            .arg("--strip-all")
            .arg(&stripped)
            .output()
            .expect("spawn strip");
        assert!(
            output.status.success(),
            "strip failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut args: Vec<std::ffi::OsString> =
            common.iter().map(std::ffi::OsString::from).collect();
        args.extend([
            "-o".into(),
            workload.clone().into(),
            fixture.join("workload.c").into(),
            "-ldl".into(),
        ]);
        pub_gcc(&args);
        let mut args = shared.clone();
        args.extend([
            ls_provider.clone().into(),
            legacy.join("provider.c").into(),
            backend.clone().into(),
        ]);
        pub_gcc(&args);
        let mut args: Vec<std::ffi::OsString> =
            common.iter().map(std::ffi::OsString::from).collect();
        args.extend([
            "-o".into(),
            lshold.clone().into(),
            legacy.join("hold.c").into(),
            "-ldl".into(),
        ]);
        pub_gcc(&args);
        PubBuild {
            backend,
            provider,
            stripped,
            workload,
            ls_provider,
            lshold,
        }
    })
    .clone()
}

fn pub_gcc(args: &[std::ffi::OsString]) {
    let rest: Vec<&std::ffi::OsStr> = args.iter().map(AsRef::as_ref).collect();
    let output = Command::new("gcc").args(&rest).output().expect("spawn gcc");
    assert!(
        output.status.success(),
        "gcc failed ({rest:?}): {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn pub_tmp(name: &str) -> PathBuf {
    let base =
        std::option_env!("CARGO_TARGET_TMPDIR").map_or_else(std::env::temp_dir, PathBuf::from);
    let dir = base.join(format!("pub15-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// One printed table: version word plus every entry pointer + symbol.
#[derive(Debug, Clone)]
struct TablePrint {
    index: i64,
    addr: u64,
    major: u8,
    minor: u8,
    nentry: usize,
    entries: Vec<(u64, String)>,
}

#[derive(Debug)]
struct PublishBlock {
    legacy: TablePrint,
    elements: Vec<TablePrint>,
}

fn parse_hex_addr(text: &str) -> u64 {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    assert_ne!(text, "(nil)", "fixture tables never print NULL addresses");
    u64::from_str_radix(digits, 16).expect("hex address")
}

fn parse_table_addr(text: &str) -> u64 {
    if text == "(nil)" {
        // A poked NULL hole (Package F): the entry is genuinely absent.
        return 0;
    }
    parse_hex_addr(text)
}

fn parse_keyed(line: &str, key: &str) -> String {
    line.split_whitespace()
        .find_map(|field| field.strip_prefix(key))
        .unwrap_or_else(|| panic!("{line:?} has no {key} field"))
        .to_string()
}

fn read_table_print(lines: &mut impl Iterator<Item = String>) -> TablePrint {
    let head = lines.next().expect("TABLE line");
    assert!(head.starts_with("TABLE "), "expected TABLE, got {head:?}");
    let index = parse_keyed(&head, "index=").parse().expect("index");
    let addr = parse_hex_addr(&parse_keyed(&head, "addr="));
    let major = parse_keyed(&head, "major=").parse().expect("major");
    let minor = parse_keyed(&head, "minor=").parse().expect("minor");
    let nentry = parse_keyed(&head, "nentry=").parse().expect("nentry");
    let mut entries = Vec::with_capacity(nentry);
    for ord in 0..nentry {
        let line = lines.next().expect("E line");
        assert!(line.starts_with("E "), "expected E, got {line:?}");
        let got: usize = parse_keyed(&line, "ord=").parse().expect("ord");
        assert_eq!(got, ord, "entries print in ordinal order");
        entries.push((
            parse_table_addr(&parse_keyed(&line, "addr=")),
            parse_keyed(&line, "sym="),
        ));
    }
    TablePrint {
        index,
        addr,
        major,
        minor,
        nentry,
        entries,
    }
}

/// A live `workload stage` child: real factory calls, printed bytes.
struct StageChild {
    child: Child,
    stdin: ChildStdin,
    out: BufReader<std::process::ChildStdout>,
    pid: u32,
}

impl StageChild {
    fn spawn(workload: &Path, provider: &Path) -> Self {
        let mut child = Command::new(workload)
            .arg(provider)
            .arg("stage")
            .arg("0")
            .arg("/dev/null")
            .arg("/dev/null")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .die_with_parent()
            .spawn()
            .expect("spawn workload stage");
        let stdin = child.stdin.take().expect("piped stdin");
        let mut out = BufReader::new(child.stdout.take().expect("piped stdout"));
        let mut hello = String::new();
        out.read_line(&mut hello).expect("STAGE hello");
        let pid: u32 = parse_keyed(hello.trim(), "pid=")
            .parse()
            .expect("stage pid");
        assert_eq!(pid, child.id(), "staged pid must be the child");
        Self {
            child,
            stdin,
            out,
            pid,
        }
    }

    fn command(&mut self, line: &str) {
        self.stdin
            .write_all(line.as_bytes())
            .expect("write stage command");
        self.stdin.write_all(b"\n").expect("write newline");
        self.stdin.flush().expect("flush stage command");
    }

    fn line(&mut self) -> String {
        let mut text = String::new();
        let read = self.out.read_line(&mut text).expect("read stage reply");
        assert!(read > 0, "stage child exited mid-protocol");
        assert!(!text.starts_with("ERROR"), "stage child reported: {text:?}");
        text.trim_end().to_string()
    }

    fn alloc(&mut self, fwd: i32, fail: i32) -> (i64, u64) {
        self.command(&format!("A {fwd} {fail}"));
        let reply = self.line();
        assert!(reply.starts_with("ALLOC "), "expected ALLOC, got {reply:?}");
        (
            parse_keyed(&reply, "idx=").parse().expect("idx"),
            parse_hex_addr(&parse_keyed(&reply, "table=")),
        )
    }

    fn free(&mut self, idx: i64) {
        self.command(&format!("F {idx}"));
        let reply = self.line();
        assert_eq!(reply, format!("FREED idx={idx}"));
    }

    fn publish(&mut self) -> PublishBlock {
        self.command("P");
        let begin = self.line();
        assert!(
            begin.starts_with("PUBLISH begin "),
            "expected PUBLISH begin, got {begin:?}"
        );
        let count: usize = parse_keyed(&begin, "count=").parse().expect("count");
        let mut raw = Vec::new();
        loop {
            let text = self.line();
            if text == "PUBLISH end" {
                break;
            }
            raw.push(text);
        }
        let mut lines = raw.into_iter();
        let legacy = read_table_print(&mut lines);
        assert_eq!(legacy.index, -1, "first publish is C_GetFunctionList");
        let mut elements = Vec::new();
        for _ in 0..count {
            elements.push(read_table_print(&mut lines));
        }
        assert!(lines.next().is_none(), "publish block has no tail");
        assert_eq!(elements.len(), count);
        // The list's legacy element and the direct C_GetFunctionList return
        // are the same table, printed twice.
        let listed = elements
            .iter()
            .find(|table| table.index == -1)
            .expect("list carries the legacy element");
        assert_eq!(listed.addr, legacy.addr, "one legacy table, two routes");
        assert_eq!(listed.entries, legacy.entries);
        PublishBlock { legacy, elements }
    }

    fn backend_addrs(&mut self) -> std::collections::BTreeMap<u32, u64> {
        self.command("B");
        let mut addrs = std::collections::BTreeMap::new();
        loop {
            let text = self.line();
            if text == "BACKEND end" {
                break;
            }
            assert!(
                text.starts_with("BACKEND "),
                "expected BACKEND, got {text:?}"
            );
            addrs.insert(
                parse_keyed(&text, "ord=").parse().expect("ord"),
                parse_hex_addr(&parse_keyed(&text, "addr=")),
            );
        }
        assert_eq!(addrs.len(), 6, "six backend entries");
        addrs
    }

    /// The dormant template pool, or `None` when the build hides it.
    fn templates(&mut self) -> Option<Vec<TablePrint>> {
        self.command("T");
        let first = self.line();
        if first == "TEMPLATE unknown" {
            return None;
        }
        let mut raw = vec![first];
        loop {
            let text = self.line();
            if text == "TEMPLATE end" {
                break;
            }
            raw.push(text);
        }
        let mut lines = raw.into_iter();
        let mut tables = Vec::new();
        for idx in 0..64 {
            let table = read_table_print(&mut lines);
            assert_eq!(table.index, idx, "templates print pool order");
            tables.push(table);
        }
        assert!(lines.next().is_none(), "template block has no tail");
        Some(tables)
    }

    /// Drive `C_GetInterface` in the child: `name` is `None` for a NULL
    /// (default-interface) request; `version` is `None` for a NULL version.
    fn gi(&mut self, name: Option<&str>, version: Option<(u8, u8)>) -> IfacePrint {
        let command = match (name, version) {
            (None, None) => "G -".to_string(),
            (Some(name), None) => format!("G {name}"),
            (None, Some((major, minor))) => format!("G - {major} {minor}"),
            (Some(name), Some((major, minor))) => format!("G {name} {major} {minor}"),
        };
        self.command(&command);
        let reply = self.line();
        assert!(reply.starts_with("IFACE "), "expected IFACE, got {reply:?}");
        let table_raw = parse_keyed(&reply, "table=");
        IfacePrint {
            rv: parse_keyed(&reply, "rv=").parse().expect("rv"),
            name: parse_keyed(&reply, "name="),
            table: if table_raw == "(nil)" {
                0
            } else {
                parse_hex_addr(&table_raw)
            },
            flags: parse_keyed(&reply, "flags=").parse().expect("flags"),
        }
    }

    fn set_version(&mut self, idx: i64, major: u8, minor: u8) {
        self.command(&format!("V {idx} {major} {minor}"));
        let reply = self.line();
        assert_eq!(
            reply,
            format!("VERSION idx={idx} major={major} minor={minor}")
        );
    }

    fn poke(&mut self, idx: i64, ord: usize, mode: u32) {
        self.command(&format!("M {idx} {ord} {mode}"));
        let reply = self.line();
        assert_eq!(reply, format!("POKED idx={idx} ord={ord} mode={mode}"));
    }

    /// Call entry `ord` on wrapper `idx` `n` times through the published
    /// heap table; returns the last return code.
    fn call(&mut self, idx: i64, ord: usize, n: u32) -> u64 {
        self.command(&format!("C {idx} {ord} {n}"));
        let reply = self.line();
        assert!(
            reply.starts_with("CALLED "),
            "expected CALLED, got {reply:?}"
        );
        parse_keyed(&reply, "rv=").parse().expect("rv")
    }
}

/// One printed `C_GetInterface` result: `table` is 0 when the factory
/// returned an error and no interface.
#[derive(Debug, Clone)]
struct IfacePrint {
    rv: u64,
    name: String,
    table: u64,
    flags: u64,
}

impl Drop for StageChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A live `lshold` child for the legacy-static provider.
struct LsChild {
    child: Child,
    stdin: ChildStdin,
    publish: PublishBlock,
    calls: Vec<(u32, u64)>,
    pid: u32,
}

impl LsChild {
    fn spawn(
        lshold: &Path,
        provider: &Path,
        log: &Path,
        ords: &str,
        preload: Option<&Path>,
    ) -> Self {
        let mut command = Command::new(lshold);
        command.arg(provider).arg(log).arg(ords);
        if let Some(preload) = preload {
            command.env("LD_PRELOAD", preload);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .die_with_parent()
            .spawn()
            .expect("spawn lshold");
        let stdin = child.stdin.take().expect("piped stdin");
        let mut out = BufReader::new(child.stdout.take().expect("piped stdout"));
        let mut next = move || {
            let mut text = String::new();
            let read = out.read_line(&mut text).expect("read lshold reply");
            assert!(read > 0, "lshold exited mid-protocol");
            text.trim_end().to_string()
        };
        let hello = next();
        let pid: u32 = parse_keyed(&hello, "pid=").parse().expect("lshold pid");
        assert_eq!(pid, child.id(), "held pid must be the child");
        let begin = next();
        assert_eq!(begin, "PUBLISH begin count=1");
        let mut raw = Vec::new();
        loop {
            let text = next();
            if text == "PUBLISH end" {
                break;
            }
            raw.push(text);
        }
        let mut lines = raw.into_iter();
        let legacy = read_table_print(&mut lines);
        assert_eq!(legacy.index, -1);
        assert!(lines.next().is_none());
        let mut calls = Vec::new();
        loop {
            let text = next();
            if text == "READY" {
                break;
            }
            assert!(text.starts_with("CALL "), "expected CALL, got {text:?}");
            calls.push((
                parse_keyed(&text, "ord=").parse().expect("ord"),
                parse_keyed(&text, "rv=").parse().expect("rv"),
            ));
        }
        Self {
            child,
            stdin,
            publish: PublishBlock {
                legacy,
                elements: Vec::new(),
            },
            calls,
            pid,
        }
    }

    fn release(mut self) {
        let _ = self.stdin.write_all(b"X\n");
        let _ = self.stdin.flush();
        let status = self.child.wait().expect("wait lshold");
        assert!(status.success(), "lshold must exit cleanly");
    }
}

impl Drop for LsChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Hand-rolled `/proc/<pid>/maps` parse: the tests' independent
/// address-to-file-offset authority (no engine maps code on this path).
#[derive(Debug, Clone)]
struct MapLite {
    start: u64,
    end: u64,
    perms: String,
    offset: u64,
    dev_major: u64,
    dev_minor: u64,
    ino: u64,
    path: String,
}

impl MapLite {
    fn snapshot(pid: u32) -> Vec<Self> {
        let text = std::fs::read_to_string(format!("/proc/{pid}/maps")).expect("read maps");
        let mut maps = Vec::new();
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            let range = fields.next().expect("maps range");
            let perms = fields.next().expect("maps perms").to_string();
            let offset = u64::from_str_radix(fields.next().expect("maps offset"), 16).expect("off");
            let dev = fields.next().expect("maps dev");
            let (major, minor) = dev.split_once(':').expect("dev major:minor");
            let ino = fields.next().expect("maps ino").parse().expect("ino");
            let path = fields.next().unwrap_or_default().to_string();
            let (start, end) = range.split_once('-').expect("start-end");
            maps.push(Self {
                start: u64::from_str_radix(start, 16).expect("start"),
                end: u64::from_str_radix(end, 16).expect("end"),
                perms,
                offset,
                dev_major: u64::from_str_radix(major, 16).expect("major"),
                dev_minor: u64::from_str_radix(minor, 16).expect("minor"),
                ino,
                path,
            });
        }
        assert!(!maps.is_empty(), "maps snapshot is never empty");
        maps
    }

    fn containing(maps: &[Self], addr: u64) -> Option<&Self> {
        maps.iter()
            .find(|mapping| mapping.start <= addr && addr < mapping.end)
    }

    /// File offset + identity for a file-backed address.
    fn file_target(maps: &[Self], addr: u64) -> (String, u64, (u64, u64, u64)) {
        let mapping =
            Self::containing(maps, addr).unwrap_or_else(|| panic!("{addr:#x} is unmapped"));
        assert_ne!(mapping.ino, 0, "{addr:#x} must be file-backed");
        assert_eq!(
            mapping.perms.as_bytes().first(),
            Some(&b'r'),
            "{addr:#x} must be readable"
        );
        assert!(
            !mapping.path.is_empty() && !mapping.path.starts_with('['),
            "{addr:#x} must have a usable path, not {:?}",
            mapping.path
        );
        (
            mapping.path.clone(),
            mapping.offset + (addr - mapping.start),
            (mapping.dev_major, mapping.dev_minor, mapping.ino),
        )
    }
}

/// What the probe captures for a `C_GetFunctionList` return: the full
/// table prefix. `entries` are the child's own printed entry addresses.
fn gfl_record(pid: u32, table: &TablePrint, hooks: &HookRegistry) -> DiscoveryRecord {
    assert!(table.nentry <= p11scope_ebpf_common::DISCOVERY_POINTERS);
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
    record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    record.hook_ts_ns = crate::attach::monotonic_ns().unwrap_or(0);
    record.table_ptr = table.addr;
    record.version_major = table.major;
    record.version_minor = table.minor;
    record.symbol_id = hooks.id("C_GetFunctionList").expect("builtin hook id");
    record.name_class = DISCOVERY_NAME_NA;
    for (slot, (addr, _)) in record
        .pointers
        .iter_mut()
        .take(68)
        .zip(table.entries.iter())
    {
        *slot = *addr;
    }
    record.pointers_attempted = u8::try_from(table.nentry.min(68)).expect("legacy bound fits");
    record.completed_prefix = record.pointers_attempted;
    record.usable_n = record.pointers_attempted;
    assert!(
        valid_discovery_record(&record),
        "synthetic gfl record must satisfy the transport contract"
    );
    record
}

/// What the probe captures for one `C_GetInterfaceList` element with a
/// nonstandard name: the table address only, never the bytes (the
/// transport contract forbids a prefix unless the name is exact-standard).
fn element_record(
    pid: u32,
    table_addr: u64,
    element_index: u8,
    announced: u32,
    hooks: &HookRegistry,
) -> DiscoveryRecord {
    assert!(element_index < DISCOVERY_INTERFACES);
    assert!(announced > u32::from(element_index));
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN;
    record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    record.hook_ts_ns = crate::attach::monotonic_ns().unwrap_or(0);
    record.table_ptr = table_addr;
    record.interface_index = element_index;
    record.announced_count = announced;
    record.name_class = DISCOVERY_NAME_OTHER;
    record.symbol_id = hooks.id("C_GetInterfaceList").expect("builtin hook id");
    assert!(
        valid_discovery_record(&record),
        "synthetic element record must satisfy the transport contract"
    );
    record
}

/// Element records for one publish block in list order: wrappers in
/// ascending index order, the legacy element last.
fn publish_records(pid: u32, publish: &PublishBlock, hooks: &HookRegistry) -> Vec<DiscoveryRecord> {
    let announced = u32::try_from(publish.elements.len()).expect("few elements");
    publish
        .elements
        .iter()
        .enumerate()
        .map(|(position, table)| {
            element_record(
                pid,
                table.addr,
                u8::try_from(position).expect("few elements"),
                announced,
                hooks,
            )
        })
        .collect()
}

/// What the probe captures for a successful `C_GetInterface` return: the
/// request classification, the bound hook, the result classification and
/// the table address. No entry bytes travel for nonstandard names (the
/// transport contract forbids a prefix there); the engine re-validates
/// the table from memory either way. `request`/`result` are
/// `(name class, version class, flags)`.
fn gi_record(
    pid: u32,
    binding_id: u64,
    request: (u8, u8, u64),
    table_addr: u64,
    result: (u8, u8, u64),
) -> DiscoveryRecord {
    assert_ne!(table_addr, 0, "success carries a table");
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    record.hook_ts_ns = crate::attach::monotonic_ns().unwrap_or(0);
    record.case_id = request.0;
    record.interface_index = request.1;
    record.request_flags = request.2;
    record.binding_id = binding_id;
    record.table_ptr = table_addr;
    record.name_class = result.0;
    record.selection_version_class = result.1;
    record.interface_flags = result.2;
    assert!(
        valid_discovery_record(&record),
        "synthetic gi record must satisfy the transport contract"
    );
    record
}

/// What the probe captures for a failed `C_GetInterface` return: the
/// request classification and the return code, never a table.
fn gi_failure_record(
    pid: u32,
    binding_id: u64,
    request: (u8, u8, u64),
    rv: u64,
) -> DiscoveryRecord {
    assert_ne!(rv, 0, "failure carries a return code");
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    record.hook_ts_ns = crate::attach::monotonic_ns().unwrap_or(0);
    record.case_id = request.0;
    record.interface_index = request.1;
    record.request_flags = request.2;
    record.binding_id = binding_id;
    record.return_rv = rv;
    record.name_class = DISCOVERY_NAME_NA;
    record.selection_version_class = DISCOVERY_VERSION_NULL;
    assert!(
        valid_discovery_record(&record),
        "synthetic gi failure must satisfy the transport contract"
    );
    record
}

/// A successful `C_GetInterface` return with a carried exact-standard
/// prefix, as the probe emits for exact-name V3 results. SYNTHETIC: no
/// fixture interface is exact-named, so this exercises the engine's
/// carried-prefix cross-check against live bytes, not a real probe row.
fn gi_record_with_prefix(
    pid: u32,
    binding_id: u64,
    request: (u8, u8, u64),
    table: &TablePrint,
    result_version: u8,
    result_flags: u64,
) -> DiscoveryRecord {
    assert!(table.nentry <= p11scope_ebpf_common::DISCOVERY_POINTERS);
    let mut record = gi_record(
        pid,
        binding_id,
        request,
        table.addr,
        (DISCOVERY_NAME_EXACT_STANDARD, result_version, result_flags),
    );
    for (slot, (addr, _)) in record.pointers.iter_mut().zip(table.entries.iter()) {
        *slot = *addr;
    }
    record.pointers_attempted = u8::try_from(table.nentry).expect("nentry fits");
    record.completed_prefix = record.pointers_attempted;
    record.usable_n = record.pointers_attempted;
    assert!(
        valid_discovery_record(&record),
        "synthetic prefixed gi record must satisfy the transport contract"
    );
    record
}

/// A live `C_GetInterface` selection binding for the view's provider, as
/// the attach path would establish it: a loader context for attribution
/// plus a capture-local binding minted through the engine's own ID space.
/// The context carries no mapping (nothing here exercises loader-record
/// behavior); only its view membership matters to selection attribution.
fn gi_binding(
    engine: &mut Engine,
    view: ProcessViewId,
    object: PinnedObjectId,
) -> SelectionBindingFact {
    use p11scope_manifest::elf::SymbolFact;

    let spec = LoaderContextSpec {
        view,
        loader: object,
        mapping: None,
        hook: SymbolFact {
            virtual_address: 0,
            file_offset: 0,
        },
        state_address: None,
    };
    let prepared = engine
        .loader_registry
        .preflight(spec)
        .expect("preflight test loader context");
    let context = engine
        .loader_registry
        .prepare(prepared)
        .expect("prepare test loader context");
    engine
        .loader_registry
        .mark_attached(context)
        .expect("attach test loader context");
    let module = engine
        .plan()
        .modules
        .iter()
        .find(|module| module.object == object)
        .expect("provider plan module")
        .id;
    let hook_id = engine.hooks.id("C_GetInterface").expect("builtin hook id");
    let mut binding = engine
        .selection_binding_candidate(context, view, object, 0, hook_id, module)
        .expect("mint test selection binding");
    binding.attached = true;
    engine.selection_bindings.insert(binding.id, binding);
    binding
}

/// The pinned provider object: the one scanned module exporting
/// `C_GetInterface` (unique to the provider in these tests).
fn gi_provider_object(engine: &Engine) -> PinnedObjectId {
    let mut objects = engine.modules.iter().filter_map(|module| {
        module
            .scanned
            .exports
            .iter()
            .any(|name| name == "C_GetInterface")
            .then_some(module.object)
    });
    let object = objects.next().expect("provider exports C_GetInterface");
    assert!(
        objects.next().is_none(),
        "C_GetInterface has exactly one exporting provider here"
    );
    object
}

/// Every `(subject, reason)` live loss/partial published so far.
fn skip_reasons(engine: &Engine) -> std::collections::BTreeSet<(String, String)> {
    engine
        .counters
        .object_skips
        .iter()
        .map(|skipped| (skipped.subject.clone(), skipped.reason.clone()))
        .collect()
}

/// A real scan of the live children, no manifests: initial discovery.
fn engine_over_pids(pids: &[u32]) -> Engine {
    engine_over_pids_broad(pids, false)
}

/// Task 1.6: same scan with broad admission enabled — the pool pass runs at
/// scan time and the merge lifts the heuristic cap with fit-or-refuse-whole.
fn engine_over_pids_broad(pids: &[u32], broad_admit: bool) -> Engine {
    let mut engine = scan_engine_over_pids(pids, broad_admit);
    rebuild_discovered(&mut engine).expect("rebuild after scan");
    engine
}

/// Scan without the rebuild, so the A2 probe can observe a broad total
/// refusal as evidence instead of an expect panic.
fn scan_engine_over_pids(pids: &[u32], broad_admit: bool) -> Engine {
    let hooks = HookRegistry::builtin();
    let mut engine = Engine::empty();
    engine.hooks = hooks.clone();
    engine.broad_admit = broad_admit;
    for pid in pids {
        let id = engine.allocate_view_id().expect("view id");
        let view = ProcessView::open(id, *pid).expect("retain child view");
        engine.retain_view_id(id).expect("retain view id");
        let mut counters = DiscoveryCounters::default();
        let broad = engine.broad_admit;
        let (found, pins) = scan_and_pin(
            &view,
            &[],
            &hooks,
            &mut engine.budget,
            &mut counters,
            broad,
            &mut engine.stage_timings,
        )
        .expect("scan live child");
        engine.scan_inputs.insert(
            view.id(),
            ScanInput {
                modules: found,
                pins,
                counters,
            },
        );
        engine.views.push(view);
    }
    engine
}

fn drain_records(engine: &mut Engine, records: Vec<DiscoveryRecord>) -> ScriptedSession {
    let mut session = ScriptedSession::with_records(records, 0);
    engine
        .drain_discovery_from(&mut session)
        .expect("live drain applies");
    session
}

/// `(object path, file offset)` for every plan slot, via pinned summaries.
fn slot_targets(engine: &Engine) -> std::collections::BTreeSet<(String, u64)> {
    engine
        .plan()
        .slots
        .iter()
        .map(|slot| {
            let summary = engine
                .pinned()
                .summary(slot.object)
                .expect("slot object is pinned");
            (summary.path.to_string(), slot.file_offset)
        })
        .collect()
}

/// Pinned `(device, inode)` per slot object path.
fn slot_object_keys(engine: &Engine) -> std::collections::BTreeMap<String, (u64, u64, u64)> {
    let mut keys = std::collections::BTreeMap::new();
    for slot in &engine.plan().slots {
        let summary = engine
            .pinned()
            .summary(slot.object)
            .expect("slot object is pinned");
        keys.insert(
            summary.path.to_string(),
            (
                summary.key.device.major,
                summary.key.device.minor,
                summary.key.inode,
            ),
        );
    }
    keys
}

/// Expected `(object path, file offset)` from printed tables + maps.
fn printed_targets(
    maps: &[MapLite],
    tables: &[TablePrint],
) -> std::collections::BTreeSet<(String, u64)> {
    tables
        .iter()
        .flat_map(|table| &table.entries)
        .map(|(addr, _)| {
            let (path, offset, _) = MapLite::file_target(maps, *addr);
            (path, offset)
        })
        .collect()
}

/// Mirrors `decoded_occurrence_count`'s target arm: occurrence-distinct
/// `(name, object, offset)` records across pieces.
fn occurrence_distinct(pieces: &[Vec<(String, String, u64)>]) -> usize {
    let mut seen = std::collections::BTreeSet::new();
    for piece in pieces {
        let mut occurrences = std::collections::BTreeMap::new();
        for record in piece {
            let occurrence = occurrences.entry(record.clone()).or_insert(0usize);
            seen.insert((record.0.clone(), record.1.clone(), record.2, *occurrence));
            *occurrence += 1;
        }
    }
    seen.len()
}

/// Ordinal labels for one printed table, via the shared catalog — the
/// same authority the scan decoder names entries with.
fn table_piece(table: &TablePrint, maps: &[MapLite]) -> Vec<(String, String, u64)> {
    table
        .entries
        .iter()
        .enumerate()
        .map(|(ord, (addr, _))| {
            let (path, offset, _) = MapLite::file_target(maps, *addr);
            (
                pkcs11_module::function_name(ord)
                    .expect("catalog covers every fixture ordinal")
                    .to_string(),
                path,
                offset,
            )
        })
        .collect()
}

/// Run one standard workload scenario; returns the parsed oracle JSON.
fn run_oracle(
    build: &PubBuild,
    provider: &Path,
    scenario: &str,
    seed: u64,
    dir: &Path,
) -> serde_json::Value {
    let log = dir.join(format!("{scenario}.log"));
    let oracle_path = dir.join(format!("{scenario}.oracle.json"));
    let output = Command::new(&build.workload)
        .arg(provider)
        .arg(scenario)
        .arg(seed.to_string())
        .arg(&log)
        .arg(&oracle_path)
        .output()
        .expect("spawn workload");
    assert!(
        output.status.success(),
        "workload {scenario} seed {seed} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = std::fs::read_to_string(&oracle_path).expect("read oracle");
    serde_json::from_str(&text).expect("parse oracle JSON")
}

/// Parsed oracle call: `(layer, func, idx, via, rv)`.
fn oracle_calls(oracle: &serde_json::Value) -> Vec<(String, String, u64, String, u64)> {
    oracle["expected"]
        .as_array()
        .expect("oracle expected")
        .iter()
        .map(|line| {
            let parts: Vec<&str> = line.as_str().expect("line").split_whitespace().collect();
            assert_eq!(parts.len(), 7, "log line shape");
            (
                parts[2].to_string(),
                parts[3].to_string(),
                parts[4].parse().expect("idx"),
                parts[5].to_string(),
                parts[6].parse().expect("rv"),
            )
        })
        .collect()
}

/// Fixture-contract symbol for one wrapper-table entry: the name the
/// stage print must carry (non-stripped builds only).
fn contract_sym(nentry: usize, ord: usize, idx: i64, fwd_mask: i32) -> String {
    if nentry == 68 {
        return "mw_legacy".to_string();
    }
    assert_eq!(nentry, 104);
    if ord == 65 {
        return "mw_shared_status".to_string();
    }
    if ord == 66 {
        return "mw_shared_cancel".to_string();
    }
    if let Some(ex) = EX_ORDS
        .iter()
        .position(|candidate| *candidate as usize == ord)
    {
        if fwd_mask & (1 << ex) != 0 {
            return format!("mw_backend_{ord}");
        }
        return format!("mw_closure_{ord}_{idx}");
    }
    "mw_shared".to_string()
}

/// Every printed entry carries its contract symbol: the print path and
/// the provider agree exactly. `fwds` maps wrapper index to fwd mask.
fn assert_contract_syms(publish: &PublishBlock, fwds: &[(i64, i32)]) {
    for table in std::iter::once(&publish.legacy).chain(publish.elements.iter()) {
        let fwd = fwds
            .iter()
            .find(|(idx, _)| *idx == table.index)
            .map_or(0, |(_, fwd)| *fwd);
        for (ord, (_, sym)) in table.entries.iter().enumerate() {
            assert_eq!(
                *sym,
                contract_sym(table.nentry, ord, table.index, fwd),
                "table {} ord {ord}",
                table.index
            );
        }
    }
}

/// Coverage split: wrapper-layer calls plus direct backend calls must
/// land on admitted slots; nested backend calls are out of publication
/// reach (no published table names them) and are reported separately so
/// the gap is explicit, never silent.
struct Coverage {
    admitted: std::collections::BTreeSet<(String, u64)>,
    nested_backend: std::collections::BTreeSet<(String, u64)>,
}

fn split_coverage(
    maps: &[MapLite],
    publish: &PublishBlock,
    backends: &std::collections::BTreeMap<u32, u64>,
    oracle: &serde_json::Value,
) -> Coverage {
    let by_index: std::collections::BTreeMap<i64, &TablePrint> = publish
        .elements
        .iter()
        .map(|table| (table.index, table))
        .collect();
    let mut covered = Coverage {
        admitted: std::collections::BTreeSet::new(),
        nested_backend: std::collections::BTreeSet::new(),
    };
    for (layer, func, idx, via, rv) in oracle_calls(oracle) {
        assert_eq!(rv, 0, "none of the nine scenarios fails a call");
        assert_ne!(layer, "shared", "no shared-layer calls here");
        assert_ne!(layer, "legacy", "legacy is never called here");
        let table = by_index
            .get(&(idx as i64))
            .unwrap_or_else(|| panic!("oracle calls unpublished index {idx}"));
        let ord = ex_ord(&func);
        let (addr, _) = &table.entries[ord as usize];
        // Forwarding is an address fact (backend.so mapping), never a
        // symbol fact: stripped builds print no symbols.
        let forwarded = MapLite::containing(maps, *addr)
            .unwrap_or_else(|| panic!("{func} {idx}: entry unmapped"))
            .path
            .ends_with("backend.so");
        match layer.as_str() {
            "wrapper" => {
                assert!(!forwarded, "{func} {idx}: wrapper calls never forward");
                assert_eq!(via, "direct");
                let (path, offset, _) = MapLite::file_target(maps, *addr);
                covered.admitted.insert((path, offset));
            }
            "backend" if via == "direct" => {
                assert!(forwarded, "{func} {idx}: direct backend is forwarded");
                let (path, offset, _) = MapLite::file_target(maps, *addr);
                covered.admitted.insert((path, offset));
            }
            "backend" => {
                assert_eq!(via, "nested");
                assert!(!forwarded, "{func} {idx}: nested backend is not forwarded");
                let addr = backends.get(&ord).expect("backend addr");
                let (path, offset, _) = MapLite::file_target(maps, *addr);
                covered.nested_backend.insert((path, offset));
            }
            other => panic!("unknown layer {other}"),
        }
    }
    covered
}

/// Full-lifetime costing assertions shared by every case: the whole
/// bracket stays inside its independent ceilings, and wall time is
/// measured, never assumed.
fn assert_costing(engine: &Engine, wall: std::time::Duration, label: &str) {
    let limits = engine.budget.limits();
    assert_eq!(
        limits.total_bytes,
        512 * 1024 * 1024,
        "{label}: capture cap"
    );
    assert!(
        engine.budget.attempted_io_bytes() < limits.total_bytes,
        "{label}: I/O {} bytes inside the capture cap",
        engine.budget.attempted_io_bytes()
    );
    assert!(
        engine.budget.work_units_count() <= 16 * 1024 * 1024,
        "{label}: work inside the 16 Mi ceiling"
    );
    assert!(
        engine.budget.table_candidates_count() <= 512,
        "{label}: table candidates inside the 512 ceiling"
    );
    assert!(
        engine.budget.decoded_table_entries_count() <= 512 * 104,
        "{label}: decoded entries inside the 53,248 ceiling"
    );
    assert!(
        engine.budget.interface_records_count() <= 512,
        "{label}: interface records inside the 512 ceiling"
    );
    assert!(
        wall < std::time::Duration::from_secs(120),
        "{label}: wall time {wall:?} is bounded"
    );
    eprintln!(
        "{label}: io={} work={} candidates={} entries={} interfaces={} wall={wall:?}",
        engine.budget.attempted_io_bytes(),
        engine.budget.work_units_count(),
        engine.budget.table_candidates_count(),
        engine.budget.decoded_table_entries_count(),
        engine.budget.interface_records_count(),
    );
}

/// Count-only treatment: pure live/heuristic publication evidence never
/// authorizes semantics on its own in the main plan. Fresh-manifest
/// corroboration, exact interface linkage and sole-complete tables do;
/// a stale manifest's fallback proof lends names
/// only (controller 2026-11-12 05:25). Tests with those use their own
/// assertions.
fn assert_count_only(engine: &Engine) {
    assert!(
        engine
            .plan()
            .slots
            .iter()
            .all(|slot| !slot.semantic_authorized && slot.descriptor_index == 0),
        "publication admits count-only targets, never semantic authority"
    );
}

/// Templates the file-backed sweep can see: printed pool tables whose
/// full extent (version word plus every entry slot) sits in file-backed
/// mappings. A version word alone proves nothing — decode needs all
/// 104 pointers in-snapshot.
fn file_backed_templates<'a>(maps: &[MapLite], templates: &'a [TablePrint]) -> Vec<&'a TablePrint> {
    templates
        .iter()
        .filter(|table| {
            let extent = table.addr..table.addr + 8 + 8 * table.nentry as u64;
            extent
                .clone()
                .all(|addr| MapLite::containing(maps, addr).is_some_and(|mapping| mapping.ino != 0))
        })
        .collect()
}

/// Expected slot names from printed claimants. Mirrors the plan merge:
/// every claimant's ordinal label, `unknown` only when no claimant
/// authorizes the target.
fn expected_slot_names(
    maps: &[MapLite],
    claimants: &[(&TablePrint, bool)],
) -> std::collections::BTreeMap<(String, u64), Vec<String>> {
    let mut names: std::collections::BTreeMap<(String, u64), std::collections::BTreeSet<String>> =
        std::collections::BTreeMap::new();
    for (table, authorized) in claimants {
        for (ord, (addr, _)) in table.entries.iter().enumerate() {
            let (path, offset, _) = MapLite::file_target(maps, *addr);
            let label = if *authorized {
                pkcs11_module::function_name(ord)
                    .expect("catalog covers every fixture ordinal")
                    .to_string()
            } else {
                "unknown".to_string()
            };
            names.entry((path, offset)).or_default().insert(label);
        }
    }
    names
        .into_iter()
        .map(|(target, mut labels)| {
            if labels.len() > 1 {
                labels.remove("unknown");
            }
            (target, labels.into_iter().collect())
        })
        .collect()
}

fn actual_slot_names(engine: &Engine) -> std::collections::BTreeMap<(String, u64), Vec<String>> {
    engine
        .plan()
        .slots
        .iter()
        .map(|slot| {
            let summary = engine
                .pinned()
                .summary(slot.object)
                .expect("slot object is pinned");
            (
                (summary.path.to_string(), slot.file_offset),
                slot.names.clone(),
            )
        })
        .collect()
}

/// Physical unlocated instances, including distinct retained allocations after
/// address reuse. Compatible shorter extents are source observations of the
/// same view/address/content, rather than additional physical allocations.
fn live_instances(engine: &Engine) -> Vec<(u64, (u8, u8), bool, bool)> {
    let mut observations: Vec<_> = engine
        .modules
        .iter()
        .flat_map(|module| {
            module
                .scanned
                .tables
                .iter()
                .filter(|table| table.file_offset.is_none())
                .map(|table| (module.scanned.view, table.clone()))
        })
        .collect();
    // Use the most informative content first so a common short prefix cannot
    // merge two distinct retained allocations with different extended targets.
    observations.sort_by_key(|(_, table)| std::cmp::Reverse(table.decoded_slot_count()));
    let mut physical: Vec<(ProcessViewId, ScannedTable)> = Vec::new();
    for (view, table) in observations {
        if let Some((_, known)) = physical.iter_mut().find(|(known_view, known)| {
            *known_view == view
                && known.address == table.address
                && known.entries.starts_with(&table.entries)
                && known.null_entries.starts_with(&table.null_entries)
                && known.unpinned.starts_with(&table.unpinned)
        }) {
            known.live_return |= table.live_return;
            known.manifest_supported |= table.manifest_supported;
        } else {
            physical.push((view, table));
        }
    }
    let mut live: Vec<_> = physical
        .into_iter()
        .map(|(_, table)| {
            (
                table.address,
                table.version,
                table.live_return,
                table.manifest_supported,
            )
        })
        .collect();
    live.sort();
    live
}

fn sorted_live(
    mut instances: Vec<(u64, (u8, u8), bool, bool)>,
) -> Vec<(u64, (u8, u8), bool, bool)> {
    instances.sort();
    instances
}

/// Instance fidelity: exactly one admitted instance carries the
/// printed table's address with exactly its normalized entries — never
/// stale bytes after address reuse, never a lookalike template's.
fn assert_instance_entries(
    engine: &Engine,
    maps: &[MapLite],
    printed: &TablePrint,
    expect_live_return: bool,
) {
    let expected: Vec<(String, u64)> = printed
        .entries
        .iter()
        .map(|(addr, _)| {
            let (path, offset, _) = MapLite::file_target(maps, *addr);
            (path, offset)
        })
        .collect();
    let mut matches = engine
        .modules
        .iter()
        .flat_map(|module| &module.scanned.tables)
        .filter(|table| {
            table.address == printed.addr
                && table.version == (printed.major, printed.minor)
                && table.live_return == expect_live_return
                && table.null_entries.is_empty()
                && table.unpinned.is_empty()
                && table.entries.len() == expected.len()
                && table
                    .entries
                    .iter()
                    .zip(&expected)
                    .all(|(entry, (path, offset))| {
                        &entry.object_path == path && entry.file_offset == *offset
                    })
        });
    assert!(
        matches.next().is_some(),
        "no admitted instance carries {:#x} with the printed entries",
        printed.addr
    );
    assert!(
        matches.next().is_none(),
        "the printed content admits exactly once at {:#x}",
        printed.addr
    );
}

/// Plan linkage per template version-word offset: pins the sweep's own
/// interface triples apart from publication evidence (U-15: only an
/// `exact_standard` triple reads as `interface`; anything else reads
/// as plain heuristic).
fn template_linkage(engine: &Engine) -> std::collections::BTreeMap<u64, &'static str> {
    engine
        .plan()
        .modules
        .iter()
        .flat_map(|module| &module.tables)
        .filter(|table| table.version == (3, 2) && table.entries == 104)
        .filter_map(|table| table.file_offset.map(|offset| (offset, table.linkage)))
        .collect()
}

#[test]
fn same_allocation_observed_at_two_extents_is_one_live_instance() {
    let build = pub_build();
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..18 {
        assert_eq!(stage.alloc(0, -1).0, want);
    }
    for index in 0..17 {
        stage.free(index);
    }
    let published = stage.publish();
    let table = published
        .elements
        .iter()
        .find(|table| table.index == 17)
        .unwrap();
    let maps = MapLite::snapshot(stage.pid);
    let hooks = HookRegistry::builtin();
    let mut engine = engine_over_pids(&[stage.pid]);
    // The two ABI origins can expose different known extents of the same
    // actual allocation. Each record still gets a fresh real memory read.
    drain_records(&mut engine, vec![gfl_record(stage.pid, table, &hooks)]);
    drain_records(
        &mut engine,
        vec![element_record(stage.pid, table.addr, 0, 1, &hooks)],
    );
    assert_eq!(
        live_instances(&engine),
        vec![(table.addr, (3, 2), true, false)],
        "source observations do not manufacture another physical allocation"
    );
    let observations: Vec<_> = engine
        .modules
        .iter()
        .flat_map(|module| &module.scanned.tables)
        .filter(|observed| observed.address == table.addr)
        .collect();
    assert_eq!(
        observations.len(),
        2,
        "different known extents remain source observations"
    );
    let targets: std::collections::BTreeSet<_> = observations
        .iter()
        .flat_map(|observed| {
            observed
                .entries
                .iter()
                .map(|entry| (entry.object_path.clone(), entry.file_offset))
        })
        .collect();
    assert_eq!(targets, printed_targets(&maps, std::slice::from_ref(table)));
}

/// Case 1: no active wrappers. Only the legacy table is published; the
/// heap path stays empty, templates stay heuristic inventory, and the
/// anonymous-but-published legacy table admits with authorized names.
#[test]
fn no_active_wrappers_admits_only_templates_and_published_legacy() {
    let build = pub_build();
    let dir = pub_tmp("t1-none");
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    let maps = MapLite::snapshot(stage.pid);
    let templates = stage.templates().expect("normal build shows its pool");
    let publish = stage.publish();
    assert_eq!(publish.elements.len(), 1, "legacy list element only");
    assert_contract_syms(&publish, &[]);
    let visible = file_backed_templates(&maps, &templates);
    let visible_indices: Vec<i64> = visible.iter().map(|table| table.index).collect();
    assert_eq!(
        visible_indices,
        vec![0, 1, 2, 3],
        "the sweep sees the file tail of the pool, nothing else"
    );

    let oracle = run_oracle(&build, &build.provider, "legacy", 0, &dir);
    assert_eq!(oracle["total"].as_u64().unwrap(), 0);
    assert!(oracle["legacy"]["published"].as_bool().unwrap());

    let started = Instant::now();
    let mut engine = engine_over_pids(&[stage.pid]);
    assert_eq!(
        engine.plan().slots.len(),
        27,
        "scan-only baseline: four heuristic templates"
    );
    let hooks = HookRegistry::builtin();
    let mut records = publish_records(stage.pid, &publish, &hooks);
    records.push(gfl_record(stage.pid, &publish.legacy, &hooks));
    let session = drain_records(&mut engine, records);
    let wall = started.elapsed();

    // Exact target set: the published legacy table plus the four
    // sweep-visible templates — 1 legacy + 4x6 closures + 3 shared.
    let mut printed = vec![publish.legacy.clone()];
    printed.extend(visible.iter().map(|table| (*table).clone()));
    assert_eq!(slot_targets(&engine), printed_targets(&maps, &printed));
    assert_eq!(engine.plan().slots.len(), 28);
    assert_eq!(slot_object_keys(&engine).len(), 1, "provider only");
    assert!(
        engine.modules.iter().all(|module| module
            .scanned
            .tables
            .iter()
            .all(|table| table.file_offset.is_some() || table.version != (3, 2))),
        "no heap wrapper tables exist, none admit"
    );

    // Provenance: the legacy instance carries the live return; nothing
    // else does.
    assert_eq!(
        live_instances(&engine),
        vec![(publish.legacy.addr, (2, 40), true, false)]
    );
    assert_instance_entries(&engine, &maps, &publish.legacy, true);
    let linkage: std::collections::BTreeMap<Option<u64>, Vec<&str>> = {
        let mut by_offset: std::collections::BTreeMap<Option<u64>, Vec<&str>> =
            std::collections::BTreeMap::new();
        for module in &engine.plan().modules {
            for table in &module.tables {
                by_offset
                    .entry(table.file_offset)
                    .or_default()
                    .push(table.linkage);
            }
        }
        by_offset
    };
    assert_eq!(linkage.get(&None).map(Vec::len), Some(1));
    assert_eq!(linkage[&None], vec!["live_return"]);
    // The sweep's own triples are pinned, not widened: template[0]'s
    // unreadable-name link is not `exact_standard`, so it carries no
    // standard-layout evidence and reads as plain heuristic, never
    // `interface` (U-15; F-T2-1).
    let template_offsets: Vec<u64> = visible
        .iter()
        .map(|table| MapLite::file_target(&maps, table.addr).1)
        .collect();
    assert_eq!(
        template_linkage(&engine),
        template_offsets
            .iter()
            .zip(["heuristic", "heuristic", "heuristic", "heuristic"])
            .map(|(offset, linkage)| (*offset, linkage))
            .collect::<std::collections::BTreeMap<_, _>>(),
    );

    // Names: the published legacy table authorizes all 68 ordinal
    // labels on its one slot; every heuristic-only closure — including
    // template[0]'s, whose only link is not `exact_standard` (U-15) —
    // stays unknown.
    let template_auth = |_index: i64| false;
    let mut claimants: Vec<(&TablePrint, bool)> = vec![(&publish.legacy, true)];
    claimants.extend(
        visible
            .iter()
            .map(|table| (*table, template_auth(table.index))),
    );
    assert_eq!(
        actual_slot_names(&engine),
        expected_slot_names(&maps, &claimants)
    );
    let unknown: Vec<(String, u64)> = actual_slot_names(&engine)
        .iter()
        .filter(|(_, names)| **names == vec!["unknown".to_string()])
        .map(|(target, _)| target.clone())
        .collect();
    // 4 templates x 6 index-specific closures, plus the 3 targets they
    // share: template[0]'s link no longer authorizes them either, so
    // they lose the "known" reading they only had through it (U-15).
    assert_eq!(
        unknown.len(),
        27,
        "heuristic-only idx0-3 closures plus the 3 shared targets"
    );

    assert_eq!(engine.plan().uncorroborated_candidates, 0);
    assert!(engine.plan().skipped.is_empty());
    assert!(engine.plan().modules_skipped.is_empty());
    assert_eq!(engine.plan().modules.len(), 1);
    let piece: Vec<(String, String, u64)> = printed
        .iter()
        .flat_map(|table| table_piece(table, &maps))
        .collect();
    assert_eq!(engine.plan().entries_seen, occurrence_distinct(&[piece]));
    assert_eq!(engine.plan().entries_seen, 484);

    // Cardinality: 4 scan candidates + 1 published legacy (the gfl and
    // element records deduplicate on one runtime identity).
    assert_eq!(engine.budget.table_candidates_count(), 5);
    assert_eq!(engine.budget.decoded_table_entries_count(), 484);
    // The sweep's template[0] triple plus the live list element.
    assert_eq!(engine.budget.interface_records_count(), 2);
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        engine.plan().slots.len() - 27,
        "publication attaches exactly its new slots"
    );
    assert_count_only(&engine);
    assert_costing(&engine, wall, "t1-none");
}

/// Case 2: index 17 active with 0–3 free. The K=4 heuristic window
/// covers templates 0–3 only; publication must admit index 17's exact
/// closure set — the inversion Task 1.4 proved.
#[test]
fn holes_admit_index_17_despite_free_0_to_3() {
    let build = pub_build();
    let dir = pub_tmp("t2-holes");
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..18 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want, "first-free allocation order");
    }
    for idx in 0..17 {
        stage.free(idx);
    }
    let maps = MapLite::snapshot(stage.pid);
    let backends = stage.backend_addrs();
    let templates = stage.templates().expect("normal build shows its pool");
    let publish = stage.publish();
    let heap_indices: Vec<i64> = publish
        .elements
        .iter()
        .filter(|table| table.index >= 0)
        .map(|table| table.index)
        .collect();
    assert_eq!(heap_indices, vec![17], "only index 17 is published");
    assert_eq!(publish.elements.len(), 2, "heap 17 + legacy element");
    assert_contract_syms(&publish, &[]);

    let oracle = run_oracle(&build, &build.provider, "holes", 0, &dir);
    assert_eq!(oracle["total"].as_u64().unwrap(), 26);
    let free: Vec<i64> = oracle["free_at_call"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_i64().unwrap())
        .collect();
    for idx in 0..4 {
        assert!(free.contains(&idx), "index {idx} is free at call time");
    }
    assert_eq!(
        oracle["occupied_at_call"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_i64().unwrap())
            .collect::<Vec<_>>(),
        vec![17]
    );

    let started = Instant::now();
    let mut engine = engine_over_pids(&[stage.pid]);
    assert_eq!(engine.plan().slots.len(), 27, "scan-only baseline");
    let hooks = HookRegistry::builtin();
    let mut records = publish_records(stage.pid, &publish, &hooks);
    records.push(gfl_record(stage.pid, &publish.legacy, &hooks));
    let session = drain_records(&mut engine, records);
    let wall = started.elapsed();

    // Exact target set: heap 17 + legacy + the four visible templates.
    let visible = file_backed_templates(&maps, &templates);
    assert_eq!(visible.len(), 4);
    let heap17 = publish
        .elements
        .iter()
        .find(|table| table.index == 17)
        .expect("heap 17 published");
    let mut printed = vec![publish.legacy.clone(), heap17.clone()];
    printed.extend(visible.iter().map(|table| (*table).clone()));
    assert_eq!(slot_targets(&engine), printed_targets(&maps, &printed));
    assert_eq!(engine.plan().slots.len(), 34);
    assert_eq!(slot_object_keys(&engine).len(), 1, "provider only");

    // Both tables were published. Only the independent typed legacy return
    // supplies standard layout names; the opaque wrapper keeps unknown names.
    assert_eq!(
        live_instances(&engine),
        sorted_live(vec![
            (publish.legacy.addr, (2, 40), true, false),
            (heap17.addr, (3, 2), true, false),
        ])
    );
    assert_instance_entries(&engine, &maps, heap17, true);
    assert_instance_entries(&engine, &maps, &publish.legacy, true);
    let unlinked_live = engine
        .modules
        .iter()
        .flat_map(|module| &module.scanned.interfaces)
        .filter(|interface| interface.table.is_none())
        .count();
    assert_eq!(
        unlinked_live, 1,
        "the typed legacy proof retains its unlinked opaque metadata"
    );
    let linkage_none: Vec<&str> = engine
        .plan()
        .modules
        .iter()
        .flat_map(|module| &module.tables)
        .filter(|table| table.file_offset.is_none())
        .map(|table| table.linkage)
        .collect();
    assert_eq!(linkage_none, vec!["heuristic", "live_return"]);

    // Opaque wrappers and raw templates carry no independent standard-layout
    // proof. Their targets remain observable with unknown API names.
    let template_auth = |_index: i64| false;
    let mut claimants: Vec<(&TablePrint, bool)> = vec![(&publish.legacy, true), (heap17, false)];
    claimants.extend(
        visible
            .iter()
            .map(|table| (*table, template_auth(table.index))),
    );
    assert_eq!(
        actual_slot_names(&engine),
        expected_slot_names(&maps, &claimants)
    );

    // Workload counts: all 26 oracle calls resolve; the 13 wrapper calls
    // land on admitted slots, the 13 nested backend calls are the
    // explicit out-of-publication gap.
    let coverage = split_coverage(&maps, &publish, &backends, &oracle);
    assert_eq!(coverage.admitted.len(), 6, "six idx17 closures called");
    assert!(
        coverage
            .admitted
            .iter()
            .all(|target| slot_targets(&engine).contains(target)),
        "every wrapper call is admitted"
    );
    assert_eq!(
        coverage.nested_backend.len(),
        6,
        "six nested backend targets"
    );
    assert!(
        coverage
            .nested_backend
            .iter()
            .all(|target| !slot_targets(&engine).contains(target)),
        "nested backend stays unadmitted: no publication names it"
    );

    assert_eq!(engine.plan().uncorroborated_candidates, 0);
    assert!(engine.plan().skipped.is_empty());
    let piece: Vec<(String, String, u64)> = printed
        .iter()
        .flat_map(|table| table_piece(table, &maps))
        .collect();
    assert_eq!(engine.plan().entries_seen, occurrence_distinct(&[piece]));
    assert_eq!(engine.plan().entries_seen, 588);

    assert_eq!(engine.budget.table_candidates_count(), 6);
    assert_eq!(engine.budget.decoded_table_entries_count(), 588);
    // The sweep's triple plus two live list elements.
    assert_eq!(engine.budget.interface_records_count(), 3);
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        engine.plan().slots.len() - 27,
        "publication attaches exactly its new slots"
    );
    assert_count_only(&engine);
    assert_costing(&engine, wall, "t2-holes");
}

/// Case 3: five active wrappers. Index 4 sits beyond the K=4 heuristic
/// window; publication must admit all five closure sets exactly.
#[test]
fn five_active_wrappers_admit_all_closure_sets() {
    let build = pub_build();
    let dir = pub_tmp("t3-five");
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..5 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want, "first-free allocation order");
    }
    let maps = MapLite::snapshot(stage.pid);
    let backends = stage.backend_addrs();
    let templates = stage.templates().expect("normal build shows its pool");
    let publish = stage.publish();
    let heap_indices: Vec<i64> = publish
        .elements
        .iter()
        .filter(|table| table.index >= 0)
        .map(|table| table.index)
        .collect();
    assert_eq!(heap_indices, vec![0, 1, 2, 3, 4]);
    assert_eq!(publish.elements.len(), 6, "five heaps + legacy element");
    assert_contract_syms(&publish, &[]);

    let oracle = run_oracle(&build, &build.provider, "five", 0, &dir);
    assert_eq!(oracle["total"].as_u64().unwrap(), 120);

    let started = Instant::now();
    let mut engine = engine_over_pids(&[stage.pid]);
    assert_eq!(engine.plan().slots.len(), 27, "scan-only baseline");
    let hooks = HookRegistry::builtin();
    let mut records = publish_records(stage.pid, &publish, &hooks);
    records.push(gfl_record(stage.pid, &publish.legacy, &hooks));
    let session = drain_records(&mut engine, records);
    let wall = started.elapsed();

    // Exact target set: five heaps + legacy + visible templates. The
    // templates alias heaps 0–3, so only index 4 adds new closures.
    let visible = file_backed_templates(&maps, &templates);
    assert_eq!(visible.len(), 4);
    let mut printed = vec![publish.legacy.clone()];
    printed.extend(
        publish
            .elements
            .iter()
            .filter(|table| table.index >= 0)
            .cloned(),
    );
    printed.extend(visible.iter().map(|table| (*table).clone()));
    assert_eq!(slot_targets(&engine), printed_targets(&maps, &printed));
    assert_eq!(engine.plan().slots.len(), 34);
    assert_eq!(slot_object_keys(&engine).len(), 1, "provider only");

    // Opaque index4 callbacks admit beyond the heuristic window while their
    // standard API names remain unproven.
    let heap4 = publish
        .elements
        .iter()
        .find(|table| table.index == 4)
        .expect("heap 4 published");
    for ord in EX_ORDS {
        let (addr, sym) = &heap4.entries[ord as usize];
        assert_eq!(*sym, format!("mw_closure_{ord}_4"));
        let (path, offset, _) = MapLite::file_target(&maps, *addr);
        let names = &actual_slot_names(&engine)[&(path.clone(), offset)];
        assert_eq!(
            *names,
            vec!["unknown".to_string()],
            "idx4 ord{ord} has no standard-layout naming proof"
        );
    }

    let mut expected_live = vec![(publish.legacy.addr, (2, 40), true, false)];
    expected_live.extend(
        publish
            .elements
            .iter()
            .filter(|table| table.index >= 0)
            .map(|table| (table.addr, (3, 2), true, false)),
    );
    assert_eq!(live_instances(&engine), sorted_live(expected_live));
    for table in publish.elements.iter().filter(|table| table.index >= 0) {
        assert_instance_entries(&engine, &maps, table, true);
    }
    assert_instance_entries(&engine, &maps, &publish.legacy, true);
    let linkage_none: Vec<&str> = engine
        .plan()
        .modules
        .iter()
        .flat_map(|module| &module.tables)
        .filter(|table| table.file_offset.is_none())
        .map(|table| table.linkage)
        .collect();
    assert_eq!(
        linkage_none,
        [vec!["heuristic"; 5], vec!["live_return"]].concat()
    );

    let template_auth = |_index: i64| false;
    let mut claimants: Vec<(&TablePrint, bool)> = vec![(&publish.legacy, true)];
    claimants.extend(
        publish
            .elements
            .iter()
            .filter(|table| table.index >= 0)
            .map(|table| (table, false)),
    );
    claimants.extend(
        visible
            .iter()
            .map(|table| (*table, template_auth(table.index))),
    );
    assert_eq!(
        actual_slot_names(&engine),
        expected_slot_names(&maps, &claimants)
    );

    // Workload counts: 60 wrapper calls land on admitted slots; the 60
    // nested backend calls are the explicit gap.
    let coverage = split_coverage(&maps, &publish, &backends, &oracle);
    assert_eq!(coverage.admitted.len(), 30, "five indices x six closures");
    assert!(
        coverage
            .admitted
            .iter()
            .all(|target| slot_targets(&engine).contains(target)),
        "every wrapper call is admitted"
    );
    assert_eq!(coverage.nested_backend.len(), 6, "six backend entry points");
    assert!(
        coverage
            .nested_backend
            .iter()
            .all(|target| !slot_targets(&engine).contains(target)),
        "nested backend stays unadmitted"
    );

    assert_eq!(engine.plan().uncorroborated_candidates, 0);
    assert!(engine.plan().skipped.is_empty());
    let piece: Vec<(String, String, u64)> = printed
        .iter()
        .flat_map(|table| table_piece(table, &maps))
        .collect();
    assert_eq!(engine.plan().entries_seen, occurrence_distinct(&[piece]));
    assert_eq!(engine.plan().entries_seen, 416 + 5 * 104 + 68);

    assert_eq!(engine.budget.table_candidates_count(), 10);
    assert_eq!(
        engine.budget.decoded_table_entries_count(),
        416 + 5 * 104 + 68
    );
    // The sweep's triple plus six live list elements.
    assert_eq!(engine.budget.interface_records_count(), 7);
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        engine.plan().slots.len() - 27,
        "publication attaches exactly its new slots"
    );
    assert_count_only(&engine);
    assert_costing(&engine, wall, "t3-five");
}

/// Case 4: two processes use different indices of one inode. Occupancy
/// is process-local: the admitted set is the union across validated
/// views, pinned to one shared object identity.
#[test]
fn two_processes_union_indices_of_one_inode() {
    let build = pub_build();
    let dir = pub_tmp("t4-pair");
    let metadata = std::fs::metadata(&build.provider).unwrap();
    let ino = metadata.ino();

    // Pair A: indices {0,1}. Pair B: indices {5,6}.
    let mut stage_a = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..2 {
        let (idx, _) = stage_a.alloc(0, -1);
        assert_eq!(idx, want);
    }
    let mut stage_b = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..7 {
        let (idx, _) = stage_b.alloc(0, -1);
        assert_eq!(idx, want);
    }
    for idx in 0..5 {
        stage_b.free(idx);
    }
    assert_ne!(stage_a.pid, stage_b.pid, "two distinct processes");
    let maps_a = MapLite::snapshot(stage_a.pid);
    let maps_b = MapLite::snapshot(stage_b.pid);
    let backends_a = stage_a.backend_addrs();
    let backends_b = stage_b.backend_addrs();
    let publish_a = stage_a.publish();
    let publish_b = stage_b.publish();
    let indices_a: Vec<i64> = publish_a
        .elements
        .iter()
        .filter(|table| table.index >= 0)
        .map(|table| table.index)
        .collect();
    let indices_b: Vec<i64> = publish_b
        .elements
        .iter()
        .filter(|table| table.index >= 0)
        .map(|table| table.index)
        .collect();
    assert_eq!(indices_a, vec![0, 1]);
    assert_eq!(indices_b, vec![5, 6]);
    assert_contract_syms(&publish_a, &[]);
    assert_contract_syms(&publish_b, &[]);
    let templates = stage_a.templates().expect("normal build shows its pool");
    let visible = file_backed_templates(&maps_a, &templates);
    assert_eq!(visible.len(), 4);

    let oracle_a = run_oracle(&build, &build.provider, "pair_a", 0, &dir);
    let oracle_b = run_oracle(&build, &build.provider, "pair_b", 0, &dir);
    assert_eq!(oracle_a["total"].as_u64().unwrap(), 52);
    assert_eq!(oracle_b["total"].as_u64().unwrap(), 52);

    let started = Instant::now();
    let mut engine = engine_over_pids(&[stage_a.pid, stage_b.pid]);
    assert_eq!(engine.plan().slots.len(), 27, "scan-only baseline");
    assert_eq!(engine.modules.len(), 2, "one reconciled module per view");
    // Same inode under both views: capture-local identity agrees.
    let keys: Vec<(u64, u64, u64)> = engine
        .modules
        .iter()
        .map(|module| {
            (
                module.scanned.key.device.major,
                module.scanned.key.device.minor,
                module.scanned.key.inode,
            )
        })
        .collect();
    assert_eq!(keys[0], keys[1], "one inode across views");
    assert_eq!(keys[0].2, ino, "the fixture provider inode");
    // The engine's maps parse agrees with the test's independent parse for
    // the provider mapping in each child. st_dev is deliberately not
    // compared: on btrfs subvolumes the kernel reports a different
    // anonymous device via stat than via /proc/pid/maps for the same file,
    // so only the inode ties the two worlds together.
    for (label, maps) in [("a", &maps_a), ("b", &maps_b)] {
        let mapping = maps
            .iter()
            .find(|mapping| mapping.path == build.provider.to_string_lossy())
            .unwrap_or_else(|| panic!("child {label} maps the fixture provider"));
        assert_eq!(mapping.ino, ino, "child {label} maps the built inode");
        assert_eq!(
            (keys[0].0, keys[0].1),
            (mapping.dev_major, mapping.dev_minor),
            "child {label}: engine maps parse agrees with the independent parse",
        );
    }
    let hooks = HookRegistry::builtin();
    let mut records = publish_records(stage_a.pid, &publish_a, &hooks);
    records.push(gfl_record(stage_a.pid, &publish_a.legacy, &hooks));
    records.extend(publish_records(stage_b.pid, &publish_b, &hooks));
    records.push(gfl_record(stage_b.pid, &publish_b.legacy, &hooks));
    let session = drain_records(&mut engine, records);
    let wall = started.elapsed();

    // Union: idx0,1,5,6 heaps + one legacy + shared templates —
    // 36 closures + 3 shared + 1 legacy.
    let mut printed_a = vec![publish_a.legacy.clone()];
    printed_a.extend(
        publish_a
            .elements
            .iter()
            .filter(|table| table.index >= 0)
            .cloned(),
    );
    let mut printed_b = vec![publish_b.legacy.clone()];
    printed_b.extend(
        publish_b
            .elements
            .iter()
            .filter(|table| table.index >= 0)
            .cloned(),
    );
    let visible_owned: Vec<TablePrint> = visible.iter().map(|table| (*table).clone()).collect();
    let mut expected = printed_targets(&maps_a, &printed_a);
    expected.extend(printed_targets(&maps_b, &printed_b));
    expected.extend(printed_targets(&maps_a, &visible_owned));
    assert_eq!(slot_targets(&engine), expected);
    assert_eq!(engine.plan().slots.len(), 40);
    assert_eq!(engine.plan().modules.len(), 1, "one inode, one module");
    assert_eq!(slot_object_keys(&engine).len(), 1, "provider only");

    // Per-view provenance: each view's heaps carry their own returns.
    let mut expected_live = vec![
        (publish_a.legacy.addr, (2, 40), true, false),
        (publish_b.legacy.addr, (2, 40), true, false),
    ];
    for table in publish_a
        .elements
        .iter()
        .chain(publish_b.elements.iter())
        .filter(|table| table.index >= 0)
    {
        expected_live.push((table.addr, (3, 2), true, false));
    }
    assert_eq!(live_instances(&engine), sorted_live(expected_live));

    // Names from both views' claimants (template offsets coincide).
    let template_auth = |_index: i64| false;
    let mut names_a = expected_slot_names(&maps_a, &{
        let mut claimants_a: Vec<(&TablePrint, bool)> = vec![(&publish_a.legacy, true)];
        claimants_a.extend(
            publish_a
                .elements
                .iter()
                .filter(|table| table.index >= 0)
                .map(|table| (table, false)),
        );
        claimants_a.extend(
            visible
                .iter()
                .map(|table| (*table, template_auth(table.index))),
        );
        claimants_a
    });
    let names_b = expected_slot_names(&maps_b, &{
        let mut claimants_b: Vec<(&TablePrint, bool)> = vec![(&publish_b.legacy, true)];
        claimants_b.extend(
            publish_b
                .elements
                .iter()
                .filter(|table| table.index >= 0)
                .map(|table| (table, false)),
        );
        claimants_b
    });
    for (target, labels) in names_b {
        let entry = names_a.entry(target).or_default();
        for label in labels {
            if !entry.contains(&label) {
                entry.push(label);
            }
        }
        entry.sort();
        if entry.len() > 1 {
            entry.retain(|label| label != "unknown");
        }
    }
    assert_eq!(actual_slot_names(&engine), names_a);

    // Workload counts per process: 26 + 26 wrapper calls admitted, the
    // nested halves explicit.
    for (maps, publish, backends, oracle) in [
        (&maps_a, &publish_a, &backends_a, &oracle_a),
        (&maps_b, &publish_b, &backends_b, &oracle_b),
    ] {
        let coverage = split_coverage(maps, publish, backends, oracle);
        assert_eq!(coverage.admitted.len(), 12, "two indices x six closures");
        assert!(
            coverage
                .admitted
                .iter()
                .all(|target| slot_targets(&engine).contains(target)),
            "every wrapper call is admitted"
        );
        assert!(
            coverage
                .nested_backend
                .iter()
                .all(|target| !slot_targets(&engine).contains(target)),
            "nested backend stays unadmitted"
        );
    }

    assert_eq!(engine.plan().uncorroborated_candidates, 0);
    assert!(engine.plan().skipped.is_empty());
    // Template (name, path, offset) triples are view-independent: one
    // inode, one layout.
    let template_piece: Vec<(String, String, u64)> = visible
        .iter()
        .flat_map(|table| table_piece(table, &maps_a))
        .collect();
    let piece_a: Vec<(String, String, u64)> = printed_a
        .iter()
        .flat_map(|table| table_piece(table, &maps_a))
        .chain(template_piece.clone())
        .collect();
    let piece_b: Vec<(String, String, u64)> = printed_b
        .iter()
        .flat_map(|table| table_piece(table, &maps_b))
        .chain(template_piece)
        .collect();
    assert_eq!(
        engine.plan().entries_seen,
        occurrence_distinct(&[piece_a, piece_b])
    );

    // Cardinality: the second view's scan repeats deduplicate on file
    // identity (4 scan charges total); each view's heap tables charge
    // their own runtime identities.
    assert_eq!(engine.budget.table_candidates_count(), 10);
    // 416 scan + 416 live heaps + 136 live legacy (one per view).
    assert_eq!(engine.budget.decoded_table_entries_count(), 416 + 416 + 136);
    // One shared sweep triple (deduped across views on file identity) plus six live list elements.
    assert_eq!(engine.budget.interface_records_count(), 7);
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        engine.plan().slots.len() - 27,
        "publication attaches exactly its new slots"
    );
    assert_count_only(&engine);
    assert_costing(&engine, wall, "t4-pair");
}

/// Case 5: direct backend forwarding. The published heap table's
/// ordinals 5 and 43 point into backend.so — a different object than
/// the publishing provider — and both must admit with exact identity.
#[test]
fn direct_backend_forwarding_admits_cross_object_targets() {
    let build = pub_build();
    let dir = pub_tmp("t5-forward");
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    let mask = (1 << 1) | (1 << 4); // ordinals 5 and 43
    let (idx, _) = stage.alloc(mask, -1);
    assert_eq!(idx, 0);
    let maps = MapLite::snapshot(stage.pid);
    let backends = stage.backend_addrs();
    let templates = stage.templates().expect("normal build shows its pool");
    let publish = stage.publish();
    assert_eq!(publish.elements.len(), 2, "heap 0 + legacy element");
    assert_contract_syms(&publish, &[(0, mask)]);
    let heap0 = publish
        .elements
        .iter()
        .find(|table| table.index == 0)
        .expect("heap 0 published");

    let oracle = run_oracle(&build, &build.provider, "forward", 0, &dir);
    assert_eq!(oracle["total"].as_u64().unwrap(), 20);

    let started = Instant::now();
    let mut engine = engine_over_pids(&[stage.pid]);
    assert_eq!(engine.plan().slots.len(), 27, "scan-only baseline");
    let hooks = HookRegistry::builtin();
    let mut records = publish_records(stage.pid, &publish, &hooks);
    records.push(gfl_record(stage.pid, &publish.legacy, &hooks));
    let session = drain_records(&mut engine, records);
    let wall = started.elapsed();

    let visible = file_backed_templates(&maps, &templates);
    assert_eq!(visible.len(), 4);
    let mut printed = vec![publish.legacy.clone(), heap0.clone()];
    printed.extend(visible.iter().map(|table| (*table).clone()));
    assert_eq!(slot_targets(&engine), printed_targets(&maps, &printed));
    assert_eq!(engine.plan().slots.len(), 30);
    assert_eq!(engine.plan().modules.len(), 1, "provider module only");

    // Cross-object identity: the two forwarded targets pin backend.so,
    // a different object than the publishing provider.
    let keys = slot_object_keys(&engine);
    assert_eq!(keys.len(), 2, "provider + backend objects");
    assert!(
        keys.contains_key(&build.backend.to_string_lossy().to_string()),
        "backend.so pins the exact fixture file"
    );
    let backend_key = keys
        .iter()
        .find(|(path, _)| path.ends_with("backend.so"))
        .expect("backend.so slots exist")
        .1;
    let provider_key = keys
        .iter()
        .find(|(path, _)| path.ends_with("provider.so"))
        .expect("provider.so slots exist")
        .1;
    assert_ne!(backend_key, provider_key, "distinct pinned objects");
    let backend_slots: Vec<u64> = engine
        .plan()
        .slots
        .iter()
        .filter(|slot| {
            engine
                .pinned()
                .summary(slot.object)
                .is_some_and(|summary| summary.path.ends_with("backend.so"))
        })
        .map(|slot| slot.file_offset)
        .collect();
    let mut expected_backend: Vec<u64> = [5u32, 43]
        .iter()
        .map(|ord| MapLite::file_target(&maps, heap0.entries[*ord as usize].0).1)
        .collect();
    expected_backend.sort();
    let mut backend_slots_sorted = backend_slots.clone();
    backend_slots_sorted.sort();
    assert_eq!(backend_slots_sorted, expected_backend);
    assert_eq!(backend_slots.len(), 2, "exactly the forwarded ordinals");

    assert_eq!(
        live_instances(&engine),
        sorted_live(vec![
            (publish.legacy.addr, (2, 40), true, false),
            (heap0.addr, (3, 2), true, false),
        ])
    );
    assert_instance_entries(&engine, &maps, heap0, true);
    assert_instance_entries(&engine, &maps, &publish.legacy, true);

    // The swept templates carry no exact_standard interface link and no
    // live-return or manifest evidence of their own, so none of them
    // are authorized (U-15; F-T2-1).
    let template_auth = |_index: i64| false;
    let mut claimants: Vec<(&TablePrint, bool)> = vec![(&publish.legacy, true), (heap0, false)];
    claimants.extend(
        visible
            .iter()
            .map(|table| (*table, template_auth(table.index))),
    );
    assert_eq!(
        actual_slot_names(&engine),
        expected_slot_names(&maps, &claimants)
    );

    // Workload counts: 7 wrapper + 6 direct backend calls admitted; the
    // 7 nested backend calls are the explicit gap.
    let coverage = split_coverage(&maps, &publish, &backends, &oracle);
    assert_eq!(coverage.admitted.len(), 6, "four closures + two backend");
    assert!(
        coverage
            .admitted
            .iter()
            .all(|target| slot_targets(&engine).contains(target)),
        "every wrapper and direct call is admitted"
    );
    assert_eq!(coverage.nested_backend.len(), 4, "four nested entry points");
    assert!(
        coverage
            .nested_backend
            .iter()
            .all(|target| !slot_targets(&engine).contains(target)),
        "nested backend stays unadmitted"
    );

    assert_eq!(engine.plan().uncorroborated_candidates, 0);
    assert!(engine.plan().skipped.is_empty());
    let piece: Vec<(String, String, u64)> = printed
        .iter()
        .flat_map(|table| table_piece(table, &maps))
        .collect();
    assert_eq!(engine.plan().entries_seen, occurrence_distinct(&[piece]));
    assert_eq!(engine.plan().entries_seen, 588);

    assert_eq!(engine.budget.table_candidates_count(), 6);
    assert_eq!(engine.budget.decoded_table_entries_count(), 588);
    // The sweep's triple plus two live list elements.
    assert_eq!(engine.budget.interface_records_count(), 3);
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        engine.plan().slots.len() - 27,
        "publication attaches exactly its new slots"
    );
    assert_count_only(&engine);
    assert_costing(&engine, wall, "t5-forward");
}

/// Case 6: allocation, free, and reuse during capture. Index 17
/// publishes, is freed, and index 0 reuses its allocation; both
/// generations admit (historical allocations are retained), the reused
/// address decodes to its new content, and the second legacy
/// publication deduplicates on its runtime identity.
#[test]
fn reuse_during_capture_retains_history_and_costs_exactly() {
    let build = pub_build();
    let dir = pub_tmp("t6-reuse");
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..18 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    for idx in 0..17 {
        stage.free(idx);
    }
    let maps_a = MapLite::snapshot(stage.pid);
    let backends = stage.backend_addrs();
    let templates = stage.templates().expect("normal build shows its pool");
    let publish_a = stage.publish();
    let heap17 = publish_a
        .elements
        .iter()
        .find(|table| table.index == 17)
        .expect("heap 17 published")
        .clone();

    let started = Instant::now();
    let mut engine = engine_over_pids(&[stage.pid]);
    assert_eq!(engine.plan().slots.len(), 27, "scan-only baseline");
    let hooks = HookRegistry::builtin();
    let mut batch1 = publish_records(stage.pid, &publish_a, &hooks);
    batch1.push(gfl_record(stage.pid, &publish_a.legacy, &hooks));
    let session1 = drain_records(&mut engine, batch1);
    assert_eq!(engine.plan().slots.len(), 34, "heap 17 admitted");
    assert_eq!(engine.budget.table_candidates_count(), 6);
    let slots_batch1 = slot_targets(&engine);

    // Free 17, reuse the allocation for index 0, publish again.
    stage.free(17);
    let (reused, _) = stage.alloc(0, -1);
    assert_eq!(reused, 0, "first free index wins");
    let maps_b = MapLite::snapshot(stage.pid);
    // Mapping stability across the free + realloc between snapshots:
    // every template classifies identically under both.
    for table in &templates {
        let file_backed = |maps: &[MapLite]| {
            MapLite::containing(maps, table.addr).is_some_and(|mapping| mapping.ino != 0)
        };
        assert_eq!(
            file_backed(&maps_a),
            file_backed(&maps_b),
            "template {} is stably placed",
            table.index
        );
    }
    let publish_b = stage.publish();
    let heap0 = publish_b
        .elements
        .iter()
        .find(|table| table.index == 0)
        .expect("heap 0 published")
        .clone();
    assert_contract_syms(&publish_b, &[]);
    eprintln!(
        "t6-reuse: heap17 addr {:#x}, heap0 addr {:#x}, reused={}",
        heap17.addr,
        heap0.addr,
        heap17.addr == heap0.addr
    );
    let mut batch2 = publish_records(stage.pid, &publish_b, &hooks);
    batch2.push(gfl_record(stage.pid, &publish_b.legacy, &hooks));
    let session2 = drain_records(&mut engine, batch2);
    let wall = started.elapsed();

    // History is retained: batch-1 slots survive, and index 0's
    // instance carries its new content even where the address was
    // reused (its targets alias template 0, so no new slots join).
    let visible = file_backed_templates(&maps_b, &templates);
    assert_eq!(visible.len(), 4);
    let mut printed = vec![publish_a.legacy.clone(), heap17.clone(), heap0.clone()];
    printed.extend(visible.iter().map(|table| (*table).clone()));
    assert_eq!(slot_targets(&engine), printed_targets(&maps_b, &printed));
    assert_eq!(engine.plan().slots.len(), 34);
    assert!(
        slots_batch1
            .iter()
            .all(|target| slot_targets(&engine).contains(target)),
        "batch-1 allocations are retained, never returned"
    );
    assert_instance_entries(&engine, &maps_b, &heap0, true);
    assert_instance_entries(&engine, &maps_b, &heap17, true);
    assert_instance_entries(&engine, &maps_b, &publish_a.legacy, true);
    assert_eq!(
        live_instances(&engine),
        sorted_live(vec![
            (publish_a.legacy.addr, (2, 40), true, false),
            (heap17.addr, (3, 2), true, false),
            (heap0.addr, (3, 2), true, false),
        ])
    );

    // The second legacy publication (same view, address, content)
    // deduplicates: only heap 0 charges a new candidate.
    assert_eq!(engine.budget.table_candidates_count(), 7);
    assert_eq!(
        engine.budget.decoded_table_entries_count(),
        588 + 104,
        "batch1 588 + heap 0"
    );
    // The sweep's triple plus four live list elements across batches.
    assert_eq!(engine.budget.interface_records_count(), 5);
    assert_eq!(
        session1.attached_slots.iter().sum::<usize>(),
        34 - 27,
        "batch 1 attaches its new slots"
    );
    assert_eq!(
        session2.attached_slots.iter().sum::<usize>(),
        0,
        "batch 2 adds an aliased instance: nothing new to attach"
    );

    // Workload counts from the reuse scenario: index 17's calls plus
    // the single index-0 call, all on admitted slots.
    let oracle = run_oracle(&build, &build.provider, "reuse", 0, &dir);
    assert_eq!(oracle["total"].as_u64().unwrap(), 28);
    assert_eq!(oracle["reused"].as_i64().unwrap(), 0);
    let mut combined_elements = publish_a.elements.clone();
    combined_elements.push(heap0.clone());
    let combined = PublishBlock {
        legacy: publish_a.legacy.clone(),
        elements: combined_elements,
    };
    let coverage = split_coverage(&maps_b, &combined, &backends, &oracle);
    assert!(
        coverage
            .admitted
            .iter()
            .all(|target| slot_targets(&engine).contains(target)),
        "every wrapper call is admitted"
    );

    assert_eq!(engine.plan().uncorroborated_candidates, 0);
    assert_count_only(&engine);
    assert_costing(&engine, wall, "t6-reuse");
}

/// Case 7: a table published before capture. Publication the capture
/// never observes must stay unresolved inventory: heuristic templates
/// only, no heap tables, no legacy, no live returns anywhere — the
/// honest gap Task 1.6 starts from. A guard: passes pre- and post-fix.
#[test]
fn pre_capture_publication_stays_unresolved() {
    let build = pub_build();
    let dir = pub_tmp("t7-precapture");
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..5 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    // Publication happens BEFORE the capture starts.
    let maps = MapLite::snapshot(stage.pid);
    let templates = stage.templates().expect("normal build shows its pool");
    let publish = stage.publish();
    assert_eq!(
        publish
            .elements
            .iter()
            .filter(|table| table.index >= 0)
            .count(),
        5,
        "five heap tables really were published"
    );

    let oracle = run_oracle(&build, &build.provider, "five", 0, &dir);
    assert_eq!(oracle["total"].as_u64().unwrap(), 120);

    // The capture starts now and observes no live records at all.
    let started = Instant::now();
    let engine = engine_over_pids(&[stage.pid]);
    let wall = started.elapsed();

    let visible = file_backed_templates(&maps, &templates);
    assert_eq!(visible.len(), 4);
    let owned: Vec<TablePrint> = visible.iter().map(|table| (*table).clone()).collect();
    assert_eq!(slot_targets(&engine), printed_targets(&maps, &owned));
    assert_eq!(engine.plan().slots.len(), 27);
    assert!(
        engine
            .modules
            .iter()
            .flat_map(|module| &module.scanned.tables)
            .all(|table| table.file_offset.is_some()),
        "every instance is sweep-decoded; nothing published admits"
    );
    assert!(
        engine
            .plan()
            .modules
            .iter()
            .flat_map(|module| &module.tables)
            .all(|table| table.linkage == "interface" || table.linkage == "heuristic"),
        "no live-return linkage without observed publication"
    );
    // The missed legacy publication is a concrete gap: its slot is absent.
    let (_, legacy_offset, _) = MapLite::file_target(&maps, publish.legacy.entries[0].0);
    assert!(
        engine
            .plan()
            .slots
            .iter()
            .all(|slot| slot.file_offset != legacy_offset),
        "unobserved legacy publication admits nothing"
    );
    // Index 4's closures (beyond the window, unpublished-to-us) miss;
    // indices 0–3 observe through their aliasing templates.
    let heap4 = publish
        .elements
        .iter()
        .find(|table| table.index == 4)
        .expect("heap 4 published");
    for ord in EX_ORDS {
        let (path, offset, _) = MapLite::file_target(&maps, heap4.entries[ord as usize].0);
        assert!(
            !slot_targets(&engine).contains(&(path, offset)),
            "idx4 ord{ord} misses without publication"
        );
    }
    for idx in 0..4 {
        let heap = publish
            .elements
            .iter()
            .find(|table| table.index == idx)
            .expect("heap published");
        for ord in EX_ORDS {
            let (path, offset, _) = MapLite::file_target(&maps, heap.entries[ord as usize].0);
            assert!(
                slot_targets(&engine).contains(&(path, offset)),
                "idx{idx} ord{ord} observes via its template"
            );
        }
    }

    assert_eq!(engine.plan().uncorroborated_candidates, 0);
    assert_eq!(engine.plan().entries_seen, 416);
    assert_eq!(engine.budget.table_candidates_count(), 4);
    assert_eq!(engine.budget.decoded_table_entries_count(), 416);
    // The sweep's own interface triple (template[0]'s link) charges one
    // interface record; no live records were observed.
    assert_eq!(engine.budget.interface_records_count(), 1);
    assert_count_only(&engine);
    assert_costing(&engine, wall, "t7-precapture");
}

/// Case 8: an unknown p11-kit build. The stripped provider hides its
/// pool symbol and packs occupancy as a bitmap — publication-driven
/// admission needs neither, and admits the identical target set.
#[test]
fn unknown_build_admits_by_publication_without_layout() {
    let build = pub_build();
    let dir = pub_tmp("t8-stripped");
    let mut stage = StageChild::spawn(&build.workload, &build.stripped);
    for want in 0..5 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    let maps = MapLite::snapshot(stage.pid);
    let backends = stage.backend_addrs();
    assert!(
        stage.templates().is_none(),
        "stripped build hides its layout"
    );
    let publish = stage.publish();
    let heap_indices: Vec<i64> = publish
        .elements
        .iter()
        .filter(|table| table.index >= 0)
        .map(|table| table.index)
        .collect();
    assert_eq!(heap_indices, vec![0, 1, 2, 3, 4]);
    assert!(
        publish
            .elements
            .iter()
            .flat_map(|table| &table.entries)
            .all(|(_, sym)| sym == "-"),
        "stripped builds print no entry symbols"
    );

    let oracle = run_oracle(&build, &build.stripped, "five", 0, &dir);
    assert_eq!(oracle["total"].as_u64().unwrap(), 120);
    assert_eq!(oracle["build_variant"].as_str().unwrap(), "stripped");
    assert!(!oracle["layout_known"].as_bool().unwrap());
    let normal = run_oracle(&build, &build.provider, "five", 0, &dir);
    assert_eq!(
        oracle["counts"], normal["counts"],
        "counts are build-invariant"
    );

    let started = Instant::now();
    let mut engine = engine_over_pids(&[stage.pid]);
    let scan_baseline = engine.plan().slots.len();
    let sweep_interface_records = engine.budget.interface_records_count();
    let baseline_targets = slot_targets(&engine);
    eprintln!("t8-stripped: scan-only baseline is {scan_baseline} slots");
    // The stripped fixture's file tail may decode incidental tables depending
    // on the compiler and linker layout. This case tests publication, so retain
    // the exact pre-publication set and require the independently printed live
    // targets to be the only additions. Numeric offsets from one compiler are
    // not an oracle for another build.
    let legacy_extent =
        publish.legacy.addr..publish.legacy.addr + 8 + 8 * publish.legacy.nentry as u64;
    assert!(
        legacy_extent
            .clone()
            .all(|addr| MapLite::containing(&maps, addr).is_some_and(|mapping| mapping.ino != 0)),
        "stripped legacy sits in the file page; re-derive the merge arm if this moves"
    );
    let (legacy_path, legacy_offset, _) = MapLite::file_target(&maps, publish.legacy.entries[0].0);
    assert_eq!(
        baseline_targets
            .iter()
            .map(|(path, _)| path.clone())
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from([build.stripped.to_string_lossy().to_string()]),
        "every baseline slot pins the exact stripped fixture file"
    );
    assert!(
        baseline_targets.contains(&(legacy_path, legacy_offset)),
        "the legacy target stays in the baseline set"
    );
    let hooks = HookRegistry::builtin();
    let mut records = publish_records(stage.pid, &publish, &hooks);
    records.push(gfl_record(stage.pid, &publish.legacy, &hooks));
    let session = drain_records(&mut engine, records);
    let wall = started.elapsed();

    // The published set is layout-independent and exact; the heuristic
    // template remainder is whatever this layout's file tail decodes.
    let mut published = vec![publish.legacy.clone()];
    published.extend(
        publish
            .elements
            .iter()
            .filter(|table| table.index >= 0)
            .cloned(),
    );
    let published_targets = printed_targets(&maps, &published);
    assert_eq!(published_targets.len(), 34, "five heaps + legacy, exact");
    assert!(
        published_targets
            .iter()
            .all(|target| slot_targets(&engine).contains(target)),
        "every published target admits without layout knowledge"
    );
    // No extras or lost baseline slots: compare against the state before
    // publication plus the child's independent printed-target oracle.
    let mut union = published_targets.clone();
    union.extend(baseline_targets);
    assert_eq!(slot_targets(&engine), union, "no unaccounted slots");
    assert_eq!(
        engine.plan().uncorroborated_candidates,
        0,
        "the merged legacy bypasses; nothing heuristic spills"
    );
    eprintln!(
        "t8-stripped: {} slots, {} sweep-decoded tables, spill {}",
        engine.plan().slots.len(),
        engine
            .modules
            .iter()
            .flat_map(|module| &module.scanned.tables)
            .filter(|table| table.file_offset.is_some())
            .count(),
        engine.plan().uncorroborated_candidates,
    );
    // The stripped opaque interface admits callbacks with unknown API names.
    let heap4 = publish
        .elements
        .iter()
        .find(|table| table.index == 4)
        .expect("heap 4 published");
    for ord in EX_ORDS {
        let (path, offset, _) = MapLite::file_target(&maps, heap4.entries[ord as usize].0);
        let names = &actual_slot_names(&engine)[&(path, offset)];
        assert_eq!(
            *names,
            vec!["unknown".to_string()],
            "stripped idx4 ord{ord} has no standard-layout naming proof"
        );
    }
    // The file-backed legacy merges (scan + live are one instance with
    // the live return unioned on), so the heap-instance list carries the
    // five wrappers only.
    let at_legacy: Vec<&ScannedTable> = engine
        .modules
        .iter()
        .flat_map(|module| &module.scanned.tables)
        .filter(|table| table.address == publish.legacy.addr)
        .collect();
    assert_eq!(
        at_legacy.len(),
        1,
        "scan and live instances of one static table merge"
    );
    assert!(at_legacy[0].live_return);
    assert!(at_legacy[0].file_offset.is_some());
    assert_instance_entries(&engine, &maps, &publish.legacy, true);
    let expected_live: Vec<(u64, (u8, u8), bool, bool)> = publish
        .elements
        .iter()
        .filter(|table| table.index >= 0)
        .map(|table| (table.addr, (3, 2), true, false))
        .collect();
    assert_eq!(live_instances(&engine), sorted_live(expected_live));
    for table in publish.elements.iter().filter(|table| table.index >= 0) {
        assert_instance_entries(&engine, &maps, table, true);
    }

    // Workload counts resolve exactly as on the normal build.
    let coverage = split_coverage(&maps, &publish, &backends, &oracle);
    assert_eq!(coverage.admitted.len(), 30);
    assert!(
        coverage
            .admitted
            .iter()
            .all(|target| slot_targets(&engine).contains(target)),
        "every wrapper call is admitted"
    );

    // Six real list-element records join the independently captured initial
    // sweep count; opaque source associations do not fabricate sweep triples.
    assert_eq!(
        engine.budget.interface_records_count(),
        6 + sweep_interface_records
    );
    assert!(
        session.attached_slots.iter().sum::<usize>() == engine.plan().slots.len() - scan_baseline,
        "publication attaches exactly its new slots"
    );
    assert_count_only(&engine);
    assert_costing(&engine, wall, "t8-stripped");
}

/// A manifest that structurally agrees with the legacy-static tables
/// but records a stale identity, forcing the exact-target fallback
/// proof (and `manifest_supported`) rather than direct admission.
fn stale_ls_manifest(
    path: &str,
    entries: &[(String, u64)],
    device: (u64, u64),
    inode: u64,
) -> Manifest {
    let stale_identity = ObjectIdentity {
        kind: IdentityKind::GnuBuildId,
        value: Some("00".into()),
        sha256: Some("00".repeat(32)),
        reusable: true,
        note: None,
    };
    Manifest {
        schema: SCHEMA.to_string(),
        module_path: path.to_string(),
        objects: vec![ObjectRecord {
            id: 0,
            path: path.to_string(),
            identity: stale_identity.clone(),
        }],
        provenance_objects: vec![ProvenanceObject {
            path: path.to_string(),
            device_major: device.0,
            device_minor: device.1,
            inode,
            identity: stale_identity,
        }],
        interface_list: Acquisition::Absent,
        // One legacy surface: the manifest schema allows no more. It
        // binds the first covering table; that table bypasses K=4 while
        // the other four fit the heuristic cap — spill 1 becomes 0.
        surfaces: vec![SurfaceRecord {
            source: SurfaceSource::LegacyFunctionList,
            acquisition: Acquisition::Ok,
            version: Some(Version {
                major: 2,
                minor: 40,
            }),
            walk: WalkOutcome::Full,
            functions: entries
                .iter()
                .map(|(name, offset)| FunctionRecord {
                    name: name.clone(),
                    resolution: Resolution::Resolved {
                        object: 0,
                        file_offset: *offset,
                    },
                })
                .collect(),
        }],
        vendor_interfaces: vec![],
        alias_groups: vec![],
        selection_evidence: Default::default(),
        getters: Vec::new(),
    }
}

/// Case 9: a non-p11-kit legacy static table. Five file-backed static
/// tables: scan-only admits the fitting family whole with unknown names; a
/// stale manifest's exact-target fallback binds one table (bypass +
/// authorized names + linkage "manifest"); a live return merges with the
/// scan instance (bypass + linkage "live_return").
/// Guards: static behavior that must survive the heap work.
#[test]
fn legacy_static_table_scan_manifest_and_live() {
    let build = pub_build();
    let dir = pub_tmp("t9-ls");
    // PA-9/C1 sidecar: one small provider preloaded into the holder, so the
    // first plan holds a non-closure provider beside the five-table closure
    // array and whole admission applies; the closure stays unnamed. The
    // sidecar makes no calls, so the exact call bytes below are unaffected.
    let sidecar_c =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/legacy-static/sidecar.c");
    let sidecar = dir.join("sidecar.so");
    let mut args: Vec<std::ffi::OsString> = [
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fPIC",
        "-shared",
        "-Wl,-z,defs",
        "-o",
    ]
    .iter()
    .map(std::ffi::OsString::from)
    .collect();
    args.push(sidecar.clone().into());
    args.push(sidecar_c.into());
    pub_gcc(&args);
    let log = dir.join("ls.log");
    let holder = LsChild::spawn(
        &build.lshold,
        &build.ls_provider,
        &log,
        "0,1,2,0,43",
        Some(&sidecar),
    );
    assert_eq!(
        holder.calls,
        vec![(0, 0), (1, 0), (2, 0), (0, 0), (43, 0)],
        "scripted calls return CKR_OK"
    );
    let log_lines: Vec<String> = std::fs::read_to_string(&log)
        .expect("read call log")
        .lines()
        .map(str::to_string)
        .collect();
    let expected_log: Vec<String> = [0, 1, 2, 0, 43]
        .iter()
        .map(|ord| format!("{} {} legacy L{ord} 0 direct 0", holder.pid, holder.pid))
        .collect();
    assert_eq!(log_lines, expected_log, "exact call bytes");
    let maps = MapLite::snapshot(holder.pid);
    let table0 = holder.publish.legacy.clone();
    assert_eq!(table0.nentry, 68);
    for (ord, (_, sym)) in table0.entries.iter().enumerate() {
        assert_eq!(*sym, format!("ls_fn_{ord}"), "distinct entry points");
    }
    let ls_entries: Vec<(String, u64)> = table0
        .entries
        .iter()
        .enumerate()
        .map(|(ord, (addr, _))| {
            (
                pkcs11_module::function_name(ord)
                    .expect("catalog covers legacy ordinals")
                    .to_string(),
                MapLite::file_target(&maps, *addr).1,
            )
        })
        .collect();

    // 9a: scan-only. Five heuristic tables, a closure array that fits,
    // so the family admits whole beside the preloaded sidecar provider.
    let started = Instant::now();
    let engine_a = engine_over_pids(&[holder.pid]);
    assert_eq!(engine_a.modules.len(), 2);
    let scan_tables = &engine_a
        .modules
        .iter()
        .find(|module| module.scanned.tables.len() == 5)
        .expect("the five-table closure beside the sidecar")
        .scanned
        .tables;
    assert_eq!(scan_tables.len(), 5, "all five static tables decode");
    for table in scan_tables {
        assert_eq!(table.version, (2, 40));
        assert_eq!(table.entries.len(), 68);
        assert!(table.file_offset.is_some(), "file-backed placement");
        assert!(!table.live_return);
        assert!(!table.manifest_supported);
    }
    let mut scan_addrs: Vec<u64> = scan_tables.iter().map(|table| table.address).collect();
    scan_addrs.sort();
    scan_addrs.dedup();
    assert_eq!(scan_addrs.len(), 5, "five distinct instances");
    // Slot targets for the ls closure only; the sidecar's 68 land under
    // its own path.
    let ls_targets: BTreeSet<(String, u64)> = slot_targets(&engine_a)
        .into_iter()
        .filter(|(path, _)| path.ends_with("ls/provider.so"))
        .collect();
    // 68 ls targets plus the sidecar's 68.
    assert_eq!(engine_a.plan().slots.len(), 68 + 68);
    assert_eq!(
        ls_targets,
        printed_targets(&maps, std::slice::from_ref(&table0))
    );
    assert!(
        engine_a
            .plan()
            .slots
            .iter()
            .all(|slot| slot.names.as_slice() == ["unknown"]),
        "scan-only heuristic tables stay unknown"
    );
    let linkage_a: Vec<&str> = engine_a
        .plan()
        .modules
        .iter()
        .find(|module| module.tables.len() == 5)
        .expect("the five-table closure beside the sidecar")
        .tables
        .iter()
        .map(|table| table.linkage)
        .collect();
    assert_eq!(linkage_a, vec!["heuristic"; 5], "no sweep triples here");
    assert_eq!(
        engine_a.plan().uncorroborated_candidates,
        0,
        "the fitting family admits whole, nothing spills"
    );
    // Five ls tables plus the sidecar's one, 68 entries each.
    assert_eq!(engine_a.plan().entries_seen, 6 * 68);
    assert_eq!(engine_a.budget.table_candidates_count(), 6);
    assert_eq!(engine_a.budget.decoded_table_entries_count(), 6 * 68);
    // The scripted calls land on admitted slots.
    for ord in [0, 1, 2, 43] {
        let (path, offset, _) = MapLite::file_target(&maps, table0.entries[ord].0);
        assert!(
            ls_targets.contains(&(path, offset)),
            "called ordinal {ord} is admitted"
        );
    }
    // Scan-only: five heuristic ls tables plus the heuristic sidecar
    // (sc_fn_* stubs, no standard exports or interfaces) stay count-only.
    assert_count_only(&engine_a);

    // 9b: a stale manifest's exact-target fallback supports all five.
    let mut engine_b = engine_over_pids(&[holder.pid]);
    let scanned_key = engine_b
        .modules
        .iter()
        .find(|module| module.scanned.tables.len() == 5)
        .expect("the five-table closure beside the sidecar")
        .scanned
        .key;
    let metadata = std::fs::metadata(&build.ls_provider).unwrap();
    assert_eq!(
        scanned_key.inode,
        metadata.ino(),
        "rendered inode is st_ino"
    );
    let manifest = stale_ls_manifest(
        &build.ls_provider.to_string_lossy(),
        &ls_entries,
        (scanned_key.device.major, scanned_key.device.minor),
        scanned_key.inode,
    );
    let pinning = pin_manifest_objects_deferred(&manifest).expect("manifest pins");
    assert_eq!(pinning.stale.len(), 1, "one stale object");
    assert!(
        matches!(
            pinning.stale[0].reason,
            ManifestStaleReason::IdentityMismatch
        ),
        "stale by identity, not by locator"
    );
    engine_b.manifest_inputs.push(ManifestInput {
        path: PathBuf::from("ls-stale.json"),
        manifest,
        pins: pinning.pins,
        stale: pinning.stale,
    });
    rebuild_discovered(&mut engine_b).expect("fallback proof completes");
    let ls_scanned_b = &engine_b
        .modules
        .iter()
        .find(|module| module.scanned.tables.len() == 5)
        .expect("the five-table closure beside the sidecar")
        .scanned;
    let supported: Vec<u64> = ls_scanned_b
        .tables
        .iter()
        .filter(|table| table.manifest_supported)
        .map(|table| table.address)
        .collect();
    assert_eq!(
        supported.len(),
        1,
        "the single surface binds exactly one table"
    );
    assert!(
        ls_scanned_b.tables.iter().all(|table| !table.live_return),
        "no live evidence was observed"
    );
    let ls_plan_b = engine_b
        .plan()
        .modules
        .iter()
        .find(|module| module.tables.len() == 5)
        .expect("the five-table closure beside the sidecar");
    let mut linkage_b: Vec<&str> = ls_plan_b.tables.iter().map(|table| table.linkage).collect();
    linkage_b.sort();
    assert_eq!(
        linkage_b,
        vec![
            "heuristic",
            "heuristic",
            "heuristic",
            "heuristic",
            "manifest"
        ],
        "manifest is the strongest evidence on the bound table"
    );
    assert_eq!(
        engine_b.plan().uncorroborated_candidates,
        0,
        "the bound table plus four heuristic tables all admit"
    );
    // 68 ls targets plus the sidecar's 68; only the ls slots carry
    // manifest-authorized names.
    assert_eq!(engine_b.plan().slots.len(), 68 + 68);
    for slot in engine_b
        .plan()
        .slots
        .iter()
        .filter(|slot| slot.module_ids.contains(&ls_plan_b.id))
    {
        assert_eq!(slot.names.len(), 1, "one ordinal label per target");
        assert_ne!(slot.names[0], "unknown", "manifest authorizes names");
    }
    assert_eq!(engine_b.counters.manifest_fallbacks.len(), 1);
    // Controller ruling 2026-11-12 05:25: the stale manifest lends
    // the bound table names only, never semantics. The five-table
    // closure passes no layout leg on its own (sole/getter legs
    // need exactly one static table; no linkage or export
    // agreement), so the ls slots stay count-only with the
    // heuristic sidecar.
    for slot in engine_b.plan().slots.iter() {
        if slot.object_path.ends_with("ls/provider.so") {
            assert!(
                !slot.semantic_authorized && slot.descriptor_index == 0,
                "stale-bound ls slot stays count-only: {slot:?}"
            );
        } else {
            assert!(
                slot.object_path.contains("sidecar.so"),
                "slot belongs to ls or sidecar: {slot:?}"
            );
            assert!(
                !slot.semantic_authorized && slot.descriptor_index == 0,
                "heuristic sidecar slot stays count-only: {slot:?}"
            );
        }
    }

    // 9c: a live return merges with its scan instance and bypasses.
    let mut engine_c = engine_over_pids(&[holder.pid]);
    let hooks = HookRegistry::builtin();
    let session_c = drain_records(&mut engine_c, vec![gfl_record(holder.pid, &table0, &hooks)]);
    let wall = started.elapsed();
    let ls_scanned_c = &engine_c
        .modules
        .iter()
        .find(|module| module.scanned.tables.len() == 5)
        .expect("the five-table closure beside the sidecar")
        .scanned;
    let at_published: Vec<&ScannedTable> = ls_scanned_c
        .tables
        .iter()
        .filter(|table| table.address == table0.addr)
        .collect();
    assert_eq!(
        at_published.len(),
        1,
        "scan and live instances of one static table merge"
    );
    assert!(at_published[0].live_return);
    assert!(at_published[0].file_offset.is_some());
    assert_eq!(ls_scanned_c.tables.len(), 5);
    let ls_plan_c = engine_c
        .plan()
        .modules
        .iter()
        .find(|module| module.tables.len() == 5)
        .expect("the five-table closure beside the sidecar");
    let mut linkage_c: Vec<&str> = ls_plan_c.tables.iter().map(|table| table.linkage).collect();
    linkage_c.sort();
    assert_eq!(
        linkage_c,
        vec![
            "heuristic",
            "heuristic",
            "heuristic",
            "heuristic",
            "live_return"
        ],
        "the published table bypasses; the rest stay heuristic"
    );
    assert_eq!(engine_c.plan().uncorroborated_candidates, 0);
    // 68 ls targets plus the sidecar's 68; only the ls slots carry
    // live-authorized names.
    assert_eq!(engine_c.plan().slots.len(), 68 + 68);
    for slot in engine_c
        .plan()
        .slots
        .iter()
        .filter(|slot| slot.module_ids.contains(&ls_plan_c.id))
    {
        assert_eq!(slot.names.len(), 1);
        assert_ne!(slot.names[0], "unknown", "the live return authorizes names");
    }
    assert_eq!(
        engine_c.budget.table_candidates_count(),
        6,
        "the live lower deduplicates on the scan's file identity"
    );
    assert_eq!(
        session_c.attached_slots.iter().sum::<usize>(),
        0,
        "the merge adds no new slots to attach"
    );
    // Live return stays subset-only in the main plan, so the ls tables
    // stay count-only with the heuristic sidecar.
    assert_count_only(&engine_c);
    assert_costing(&engine_c, wall, "t9-ls");

    holder.release();
}

/// Case 10 (Task 1.6): broad admission on the recognized fixed-family
/// build. Same pre-capture setup as case 7 — five wrappers published
/// before the capture, no live records observed — but broad attaches
/// every validated fixed-family target: the sweep's 4 file-backed
/// templates stay covered, and the 60 anonymous pool tables validate
/// through the shared bracketed reader and admit. Index 4's closures
/// (case 7's honest miss) are admitted here; names stay unauthorized
/// except the sweep's own template[0] interface link.
#[test]
fn broad_fixed_pool_admits_all_validated_templates() {
    let build = pub_build();
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..5 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    // Publication happens BEFORE the capture starts.
    let maps = MapLite::snapshot(stage.pid);
    let templates = stage.templates().expect("normal build shows its pool");
    assert_eq!(templates.len(), 64);
    let publish = stage.publish();
    assert_eq!(
        publish
            .elements
            .iter()
            .filter(|table| table.index >= 0)
            .count(),
        5,
        "five heap tables really were published"
    );

    // The capture starts now and observes no live records at all.
    let started = Instant::now();
    let engine = engine_over_pids_broad(&[stage.pid], true);
    let wall = started.elapsed();

    assert_eq!(engine.modules.len(), 1);
    let scanned = &engine.modules[0].scanned;
    assert_eq!(
        scanned.tables.len(),
        64,
        "4 swept templates + 60 validated pool tables"
    );
    assert!(
        scanned.tables.iter().all(|table| table.version == (3, 2)),
        "every instance is a fixed-family table"
    );
    // Identity shape (pinned loudly like t8's link order): the pool
    // crosses the file-tail/anonymous-BSS VMA split inside table 4, so
    // tables 0-4 resolve a file identity (0-3 swept, 4 spanning-read)
    // while tables 5-63 are honestly anonymous (cross-view dedup falls
    // back to slot-level union, exact all the same).
    for (index, printed) in templates.iter().enumerate() {
        if index < 5 {
            let (_, expected_offset, _) = MapLite::file_target(&maps, printed.addr);
            let found = scanned
                .tables
                .iter()
                .find(|table| {
                    table.address == printed.addr || table.file_offset == Some(expected_offset)
                })
                .unwrap_or_else(|| panic!("pool table {index} was validated"));
            assert!(
                found.file_offset.is_some(),
                "pool table {index} resolves a file identity"
            );
        } else {
            let found = scanned
                .tables
                .iter()
                .find(|table| table.address == printed.addr)
                .unwrap_or_else(|| panic!("pool table {index} was validated"));
            assert!(
                found.file_offset.is_none(),
                "pool table {index} is honestly anonymous"
            );
        }
    }
    assert!(
        scanned.tables.iter().all(|table| !table.live_return),
        "no live returns were observed"
    );
    // Distinct physical targets: 6 exercised ordinals x 64 per-index
    // closures, plus the 3 implementations every table shares.
    assert_eq!(slot_targets(&engine), printed_targets(&maps, &templates));
    assert_eq!(engine.plan().slots.len(), 384 + 3);
    assert_eq!(engine.plan().uncorroborated_candidates, 0);
    assert_eq!(engine.plan().entries_seen, 64 * 104);
    // Case 7's miss is admitted here: every published heap wrapper's
    // exercised closures resolve to admitted slots.
    for table in publish.elements.iter().filter(|table| table.index >= 0) {
        for ord in EX_ORDS {
            let (path, offset, _) = MapLite::file_target(&maps, table.entries[ord as usize].0);
            assert!(
                slot_targets(&engine).contains(&(path, offset)),
                "heap {} ord{ord} admits under broad",
                table.index,
            );
        }
    }
    // Names: no evidence authorizes any pool table. The sweep's own
    // template[0] interface link is not `exact_standard`, so it no
    // longer authorizes names by itself (U-15; F-T2-1); broad observes
    // no live records here and there is no manifest, so all 64 pool
    // tables are unlinked heuristic evidence (`unknown`).
    let claimants: Vec<(&TablePrint, bool)> =
        templates.iter().map(|table| (table, false)).collect();
    assert_eq!(
        actual_slot_names(&engine),
        expected_slot_names(&maps, &claimants)
    );
    assert_count_only(&engine);
    assert_costing(&engine, wall, "t10-broad");
}

/// Case 11 (Task 1.6): the unknown-layout build is broad's composition
/// boundary. The stripped provider hides `p11scope_fixed`, so the pool
/// pass recognizes nothing and broad admits exactly the selected set —
/// no more, no less. Publication (case 8) stays the only path in.
#[test]
fn broad_stripped_build_adds_nothing_beyond_selected() {
    let build = pub_build();
    let mut stage = StageChild::spawn(&build.workload, &build.stripped);
    for want in 0..5 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    let publish = stage.publish();
    assert_eq!(
        publish
            .elements
            .iter()
            .filter(|table| table.index >= 0)
            .count(),
        5,
        "five heap tables really were published"
    );
    assert!(
        stage.templates().is_none(),
        "stripped build hides its layout"
    );

    let started = Instant::now();
    let broad = engine_over_pids_broad(&[stage.pid], true);
    let wall = started.elapsed();
    let selected = engine_over_pids(&[stage.pid]);

    assert_eq!(broad.modules.len(), 1);
    assert_eq!(
        broad.modules[0].scanned.tables.len(),
        selected.modules[0].scanned.tables.len(),
        "broad recognizes no pool without the symbol"
    );
    assert_eq!(slot_targets(&broad), slot_targets(&selected));
    assert_eq!(
        broad.plan().slots.len(),
        selected.plan().slots.len(),
        "broad admits exactly the selected set on unknown layouts"
    );
    assert_count_only(&broad);
    assert_costing(&broad, wall, "t11-broad-stripped");
}

/// Case 12 (Task 1.6): broad is fit-or-refuse-whole. Four validated
/// heuristic tables exceed the selected profile's slot ceiling (150 targets
/// each at 512, 600 each at 2112): selected admission takes the
/// strongest-evidence prefix (3 tables) and spills 1; broad refuses the
/// module whole with zero spill — a prefix
/// would break the dormant-activation promise without forcing PARTIAL.
/// (Six tables would be a closure array, which selected admission also
/// decides whole; four keep the heuristic prefix under test.)
#[test]
fn broad_refuses_whole_when_validated_set_exceeds_budget() {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::metadata("/proc/self/ns/mnt").expect("mount namespace");
    let namespace = crate::process::MountNamespaceId {
        device: metadata.dev(),
        inode: metadata.ino(),
    };
    let key = ObjectKey {
        device: p11scope_manifest::maps::Device { major: 8, minor: 1 },
        inode: 42,
    };
    let object = PinnedObjectId(7);
    let per_table = if cfg!(feature = "wide-detailed-2112") {
        600u32
    } else {
        150u32
    };
    assert!(
        3 * per_table <= p11scope_ebpf_common::MAX_SLOTS
            && 4 * per_table > p11scope_ebpf_common::MAX_SLOTS
    );
    let tables: Vec<ScannedTable> = (0..4u32)
        .map(|table| ScannedTable {
            version: (3, 2),
            walk: "full",
            entries: (0..per_table)
                .map(|entry| ScannedEntry {
                    name: "C_Sign",
                    object: key,
                    object_path: "/pool.so".into(),
                    file_offset: u64::from(table * per_table + entry),
                })
                .collect(),
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7000 + u64::from(table),
            file_offset: Some(0x3000 + u64::from(table) * 0x400),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        })
        .collect();
    let module = ReconciledModule {
        exports: Default::default(),
        getter_present: false,
        witness_fault: false,
        scanned: ScannedModule {
            rx_examined: false,
            rx_segment_proof: RxSegmentProof::CodeOnly,
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: ProcessViewId(0),
            mount_namespace: namespace,
            key,
            path: "/pool.so".into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables,
            interfaces: vec![],
        },
        object,
        entry_objects: vec![vec![object; per_table as usize]; 4],
        forward_verified: vec![vec![false; per_table as usize]; 4],
    };
    let mut selected_counters = DiscoveryCounters::default();
    let mut tombstones = BTreeSet::new();
    let selected = build_current_plan(
        std::slice::from_ref(&module),
        &[],
        &[],
        &PinnedObjects::empty(),
        &mut selected_counters,
        &mut tombstones,
        &BTreeSet::new(),
        0,
        0,
        false,
        plan::AdmissionScope::Named,
        false,
        p11scope_ebpf_common::MAX_SLOTS,
    )
    .expect("selected plan builds");
    assert_eq!(selected.slots.len(), (3 * per_table) as usize);
    assert_eq!(selected.uncorroborated_candidates, 1);
    assert!(selected.modules_skipped.is_empty());

    // Alone, the oversized module refuses everything: the plan fails
    // closed with the whole-module refusal verbatim.
    let mut broad_counters = DiscoveryCounters::default();
    let error = build_current_plan(
        std::slice::from_ref(&module),
        &[],
        &[],
        &PinnedObjects::empty(),
        &mut broad_counters,
        &mut tombstones,
        &BTreeSet::new(),
        0,
        0,
        true,
        plan::AdmissionScope::Named,
        false,
        p11scope_ebpf_common::MAX_SLOTS,
    )
    .expect_err("broad refuses the oversized module whole");
    let text = format!("{error:?}");
    assert!(
        text.contains("/pool.so") && text.contains("refusing to attach a prefix"),
        "total refusal carries the honest whole-module shape: {text}"
    );

    // Alongside a fitting module, the plan builds: the fitting module
    // admits, the oversized one is skipped whole, and broad spills
    // nothing — never a silent prefix.
    let small_object = PinnedObjectId(8);
    let small = ReconciledModule {
        exports: Default::default(),
        getter_present: false,
        witness_fault: false,
        scanned: ScannedModule {
            rx_examined: false,
            rx_segment_proof: RxSegmentProof::CodeOnly,
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: ProcessViewId(0),
            mount_namespace: namespace,
            key,
            path: "/small.so".into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (2, 40),
                walk: "full",
                entries: (0..10u32)
                    .map(|entry| ScannedEntry {
                        name: "C_Sign",
                        object: key,
                        object_path: "/small.so".into(),
                        file_offset: 0x8000 + u64::from(entry),
                    })
                    .collect(),
                null_entries: vec![],
                unpinned: vec![],
                address: 0x9000,
                file_offset: Some(0x9000),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }],
            interfaces: vec![],
        },
        object: small_object,
        entry_objects: vec![vec![small_object; 10]],
        forward_verified: vec![vec![false; 10]],
    };
    let mut mixed_counters = DiscoveryCounters::default();
    let mixed = build_current_plan(
        &[module, small],
        &[],
        &[],
        &PinnedObjects::empty(),
        &mut mixed_counters,
        &mut tombstones,
        &BTreeSet::new(),
        0,
        0,
        true,
        plan::AdmissionScope::Named,
        false,
        p11scope_ebpf_common::MAX_SLOTS,
    )
    .expect("broad plan builds around the refusal");
    assert_eq!(mixed.slots.len(), 10);
    assert_eq!(mixed.uncorroborated_candidates, 0, "broad never spills");
    assert_eq!(mixed.modules_skipped.len(), 1);
    assert_eq!(mixed.modules_skipped[0].subject, "/pool.so");
}

/// Case 13 (Task 1.6, manual A2 probe): real-p11-kit admission
/// arithmetic. Holds the host libp11-kit mapped-but-dormant in a
/// descendant (python3 + ctypes, no calls) and prints selected-vs-broad
/// admission for the report. Run filtered, alone in the process:
/// `cargo test -p p11scope --lib broad_p11kit -- --ignored --nocapture`.
/// Asserts only host-robust invariants: selected refuses the lone
/// dormant proxy whole as awaiting publication (no slots, every table
/// spilled, one closure-awaiting-publication skip), broad never spills,
/// and a total refusal carries the whole-module shape. The exact printed
/// numbers are recorded by hand into the Task 1.6 report.
#[test]
#[ignore = "manual: needs host libp11-kit + python3; run filtered with --ignored --nocapture"]
fn broad_p11kit_admission_arithmetic() {
    let mut child = std::process::Command::new("python3")
        .arg("-c")
        .arg(
            "import ctypes, time; \
             ctypes.CDLL('libp11-kit.so.0'); \
             print('READY', flush=True); \
             time.sleep(180)",
        )
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .expect("python3 holds libp11-kit");
    let mut ready = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(child.stdout.as_mut().expect("child stdout")),
        &mut ready,
    )
    .expect("READY line");
    assert_eq!(ready.trim(), "READY");
    let pid = child.id();

    let selected = engine_over_pids(std::slice::from_ref(&pid));
    let selected_tables: usize = selected
        .modules
        .iter()
        .map(|module| module.scanned.tables.len())
        .sum();
    println!(
        "A2 selected: {} module(s) {} table(s) {} slot(s) spill={} refused={}",
        selected.modules.len(),
        selected_tables,
        selected.plan().slots.len(),
        selected.plan().uncorroborated_candidates,
        selected.plan().modules_skipped.len(),
    );
    // Closure era (PA-9/C1): a lone dormant proxy takes no prefix — the
    // capture's first plan holds no provider beside it, nothing is
    // published yet, so selected refuses it whole as awaiting publication.
    assert!(
        selected.plan().slots.is_empty(),
        "a lone dormant proxy takes no prefix without a provider beside it"
    );
    assert!(
        selected_tables > 0,
        "the scan really saw the proxy's lookalike tables"
    );
    assert_eq!(
        selected.plan().uncorroborated_candidates,
        selected_tables as u64,
        "every lookalike table spills while unpublished"
    );
    assert_eq!(
        selected.plan().modules_skipped.len(),
        1,
        "the lone proxy is the only refusal"
    );
    assert!(
        plan::is_closure_awaiting_publication(&selected.plan().modules_skipped[0].reason),
        "the lone-proxy refusal carries the awaiting-publication shape: {}",
        selected.plan().modules_skipped[0].reason,
    );

    let mut broad = scan_engine_over_pids(std::slice::from_ref(&pid), true);
    match rebuild_discovered(&mut broad) {
        Ok(()) => {
            let broad_tables: usize = broad
                .modules
                .iter()
                .map(|module| module.scanned.tables.len())
                .sum();
            println!(
                "A2 broad: {} module(s) {} table(s) {} slot(s) spill={} refused={}",
                broad.modules.len(),
                broad_tables,
                broad.plan().slots.len(),
                broad.plan().uncorroborated_candidates,
                broad.plan().modules_skipped.len(),
            );
            assert_eq!(
                broad.plan().uncorroborated_candidates,
                0,
                "broad never spills"
            );
        }
        Err(error) => {
            let text = format!("{error:?}");
            println!("A2 broad: total refusal: {text}");
            assert!(
                text.contains("refusing to attach a prefix"),
                "a broad total refusal carries the whole-module shape: {text}"
            );
        }
    }

    child.kill().expect("reap the holder");
    child.wait().expect("reap the holder");
}

/// Case 13 (Package F, E08): a named `C_GetInterface` result over a heap
/// wrapper admits exactly the same count-only endpoint set as the
/// `C_GetInterfaceList` element for that wrapper — on the normal and the
/// stripped build. The selection tuple stays authority-free: a vendor
/// name never authorizes semantics.
#[test]
fn f_e08_named_gi_heap_matches_list_element() {
    let build = pub_build();
    for (variant, provider) in [("normal", &build.provider), ("stripped", &build.stripped)] {
        let dir = pub_tmp(&format!("f13-named-{variant}"));
        let _ = &dir;
        let mut stage = StageChild::spawn(&build.workload, provider);
        // Index 17 sits beyond the template window: no sweep aliasing
        // can cover it, so the asserted admission is publication-driven.
        for want in 0..18 {
            let (idx, _) = stage.alloc(0, -1);
            assert_eq!(idx, want);
        }
        for idx in 0..17 {
            stage.free(idx);
        }
        let maps = MapLite::snapshot(stage.pid);
        let publish = stage.publish();
        let heap17 = publish
            .elements
            .iter()
            .find(|table| table.index == 17)
            .expect("heap 17 published")
            .clone();
        let iface = stage.gi(Some("P11Scope-MW-17"), None);
        assert_eq!(iface.rv, 0);
        assert_eq!(iface.name, "P11Scope-MW-17");
        assert_eq!(iface.table, heap17.addr);
        assert_eq!(iface.flags, 0);

        // Element route: the existing behavior, one list element only.
        let hooks = HookRegistry::builtin();
        let mut element_engine = engine_over_pids(&[stage.pid]);
        let element_baseline = element_engine.plan().slots.len();
        let element_session = drain_records(
            &mut element_engine,
            vec![element_record(stage.pid, heap17.addr, 0, 2, &hooks)],
        );

        // GI route: the same table through a named C_GetInterface result.
        let started = Instant::now();
        let mut gi_engine = engine_over_pids(&[stage.pid]);
        let view = gi_engine.views[0].id();
        let object = gi_provider_object(&gi_engine);
        let binding = gi_binding(&mut gi_engine, view, object);
        let record = gi_record(
            stage.pid,
            binding.id,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_NULL, 0),
            iface.table,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_V3_2, iface.flags),
        );
        let gi_baseline = gi_engine.plan().slots.len();
        let gi_session = drain_records(&mut gi_engine, vec![record]);
        let wall = started.elapsed();

        assert_eq!(
            slot_targets(&gi_engine),
            slot_targets(&element_engine),
            "{variant}: named GI admits the element's exact endpoint set"
        );
        assert_eq!(
            live_instances(&gi_engine),
            live_instances(&element_engine),
            "{variant}: identical live table instances"
        );
        assert_instance_entries(&gi_engine, &maps, &heap17, true);
        assert_eq!(
            gi_engine.budget.interface_records_count(),
            element_engine.budget.interface_records_count(),
            "{variant}: one bounded interface charge per publication record"
        );
        // The normal sweep contributes its linked triple; the stripped
        // sweep decodes no triples (unknown layout). Either way the one
        // live record charges exactly one.
        let sweep_triples = if variant == "normal" { 1 } else { 0 };
        assert_eq!(
            gi_engine.budget.interface_records_count(),
            sweep_triples + 1,
            "{variant}: the sweep triples plus one live record"
        );
        assert_eq!(
            gi_session.attached_slots.iter().sum::<usize>(),
            gi_engine.plan().slots.len() - gi_baseline,
            "{variant}: GI publication attaches exactly its new slots"
        );
        assert_eq!(
            element_session.attached_slots.iter().sum::<usize>(),
            element_engine.plan().slots.len() - element_baseline,
        );
        // The vendor name authorizes nothing: one factual tuple, no claim.
        let tuples = &gi_engine.capture_facts.visible_history().selections;
        assert_eq!(tuples.len(), 1, "{variant}: one selection tuple");
        assert_eq!(tuples[0].rv, 0);
        assert_eq!(tuples[0].authority, SelectionAuthority::None);
        assert!(
            gi_engine.selection_claims.is_empty(),
            "{variant}: no selection claim from a vendor name"
        );
        assert_count_only(&gi_engine);
        assert_count_only(&element_engine);
        assert_costing(&gi_engine, wall, &format!("f13-named-{variant}"));
    }
}

/// Case 14 (Package F, E08): forwarded entries through `C_GetInterface`
/// keep each executable endpoint's own owner, distinct from the table
/// owner — exactly as the list-element route does.
#[test]
fn f_e08_forwarded_gi_keeps_distinct_endpoint_owners() {
    let build = pub_build();
    let dir = pub_tmp("f14-forwarded");
    let _ = &dir;
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    let mask = (1 << 1) | (1 << 4); // ordinals 5 and 43
    let (idx, _) = stage.alloc(mask, -1);
    assert_eq!(idx, 0);
    let maps = MapLite::snapshot(stage.pid);
    let publish = stage.publish();
    let heap0 = publish
        .elements
        .iter()
        .find(|table| table.index == 0)
        .expect("heap 0 published")
        .clone();
    let iface = stage.gi(Some("P11Scope-MW-0"), None);
    assert_eq!(iface.rv, 0);
    assert_eq!(iface.table, heap0.addr);

    let hooks = HookRegistry::builtin();
    let mut element_engine = engine_over_pids(&[stage.pid]);
    drain_records(
        &mut element_engine,
        vec![element_record(stage.pid, heap0.addr, 0, 2, &hooks)],
    );

    let started = Instant::now();
    let mut gi_engine = engine_over_pids(&[stage.pid]);
    let view = gi_engine.views[0].id();
    let object = gi_provider_object(&gi_engine);
    let binding = gi_binding(&mut gi_engine, view, object);
    drain_records(
        &mut gi_engine,
        vec![gi_record(
            stage.pid,
            binding.id,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_NULL, 0),
            iface.table,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_V3_2, iface.flags),
        )],
    );
    let wall = started.elapsed();

    assert_eq!(
        slot_targets(&gi_engine),
        slot_targets(&element_engine),
        "forwarded GI admits the element's exact endpoint set"
    );
    // The two forwarded targets pin backend.so, a different object than
    // the publishing provider that owns the table.
    let keys = slot_object_keys(&gi_engine);
    assert_eq!(keys.len(), 2, "provider + backend objects");
    let backend_key = keys
        .iter()
        .find(|(path, _)| path.ends_with("backend.so"))
        .expect("backend.so slots exist")
        .1;
    let provider_key = keys
        .iter()
        .find(|(path, _)| path.ends_with("provider.so"))
        .expect("provider.so slots exist")
        .1;
    assert_ne!(backend_key, provider_key, "distinct pinned objects");
    let mut backend_slots: Vec<u64> = gi_engine
        .plan()
        .slots
        .iter()
        .filter(|slot| {
            gi_engine
                .pinned()
                .summary(slot.object)
                .is_some_and(|summary| summary.path.ends_with("backend.so"))
        })
        .map(|slot| slot.file_offset)
        .collect();
    backend_slots.sort();
    let mut expected_backend: Vec<u64> = [5u32, 43]
        .iter()
        .map(|ord| MapLite::file_target(&maps, heap0.entries[*ord as usize].0).1)
        .collect();
    expected_backend.sort();
    assert_eq!(backend_slots, expected_backend);
    assert_eq!(backend_slots.len(), 2, "exactly the forwarded ordinals");
    assert_instance_entries(&gi_engine, &maps, &heap0, true);
    assert_count_only(&gi_engine);
    assert_costing(&gi_engine, wall, "f14-forwarded");
}

/// Case 15 (Package F, E08): default-NULL and failure requests. A NULL
/// name resolves to the default interface (lowest live wrapper, else
/// legacy) and admits its exact table; an unknown name fails factually
/// with no admission and no loss.
#[test]
fn f_e08_null_default_and_failure_request_matrix() {
    let build = pub_build();
    let dir = pub_tmp("f15-requests");
    let _ = &dir;
    let hooks = HookRegistry::builtin();

    // NULL with a live wrapper: the default is wrapper 17's heap
    // table (index 17 sits beyond the template window, so the asserted
    // admission is publication-driven).
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..18 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    for idx in 0..17 {
        stage.free(idx);
    }
    let maps = MapLite::snapshot(stage.pid);
    let publish = stage.publish();
    let heap17 = publish
        .elements
        .iter()
        .find(|table| table.index == 17)
        .expect("heap 17 published")
        .clone();
    let iface = stage.gi(None, None);
    assert_eq!(iface.rv, 0);
    assert_eq!(iface.name, "P11Scope-MW-17");
    assert_eq!(iface.table, heap17.addr);

    let mut element_engine = engine_over_pids(&[stage.pid]);
    drain_records(
        &mut element_engine,
        vec![element_record(stage.pid, heap17.addr, 0, 2, &hooks)],
    );
    let started = Instant::now();
    let mut gi_engine = engine_over_pids(&[stage.pid]);
    let view = gi_engine.views[0].id();
    let object = gi_provider_object(&gi_engine);
    let binding = gi_binding(&mut gi_engine, view, object);
    drain_records(
        &mut gi_engine,
        vec![gi_record(
            stage.pid,
            binding.id,
            (DISCOVERY_NAME_NULL, DISCOVERY_VERSION_NULL, 0),
            iface.table,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_V3_2, iface.flags),
        )],
    );
    let wall = started.elapsed();
    assert_eq!(
        slot_targets(&gi_engine),
        slot_targets(&element_engine),
        "NULL-default GI admits the default wrapper's exact endpoint set"
    );
    assert_instance_entries(&gi_engine, &maps, &heap17, true);
    assert_count_only(&gi_engine);
    assert_costing(&gi_engine, wall, "f15-requests-null");

    // NULL with no live wrapper: the default is the legacy table. The
    // scan alone leaves it unadmitted (case 7's boundary); the NULL
    // publication admits exactly its target.
    stage.free(17);
    let maps = MapLite::snapshot(stage.pid);
    let publish = stage.publish();
    assert!(
        publish.elements.iter().all(|table| table.index < 0),
        "only the legacy element remains"
    );
    let iface = stage.gi(None, None);
    assert_eq!(iface.rv, 0);
    assert_eq!(iface.name, "P11Scope-MW-legacy");
    assert_eq!(iface.table, publish.legacy.addr);
    let mut legacy_engine = engine_over_pids(&[stage.pid]);
    let (legacy_path, legacy_offset, _) = MapLite::file_target(&maps, publish.legacy.entries[0].0);
    let legacy_target = (legacy_path, legacy_offset);
    assert!(
        !slot_targets(&legacy_engine).contains(&legacy_target),
        "scan alone leaves the legacy publication unadmitted"
    );
    let view = legacy_engine.views[0].id();
    let object = gi_provider_object(&legacy_engine);
    let binding = gi_binding(&mut legacy_engine, view, object);
    drain_records(
        &mut legacy_engine,
        vec![gi_record(
            stage.pid,
            binding.id,
            (DISCOVERY_NAME_NULL, DISCOVERY_VERSION_NULL, 0),
            iface.table,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_V2_40, iface.flags),
        )],
    );
    assert!(
        slot_targets(&legacy_engine).contains(&legacy_target),
        "NULL-default GI admits the legacy table's exact target"
    );
    assert!(
        legacy_engine.selection_claims.is_empty(),
        "no selection claim is needed for publication admission"
    );

    // Unknown name: the factory fails; the record is factual evidence
    // only — no admission, no new loss.
    let iface = stage.gi(Some("P11Scope-NOPE"), None);
    assert_ne!(iface.rv, 0);
    assert_eq!(iface.table, 0);
    let mut fail_engine = engine_over_pids(&[stage.pid]);
    let baseline_slots = slot_targets(&fail_engine);
    let baseline_skips = skip_reasons(&fail_engine);
    let view = fail_engine.views[0].id();
    let object = gi_provider_object(&fail_engine);
    let binding = gi_binding(&mut fail_engine, view, object);
    drain_records(
        &mut fail_engine,
        vec![gi_failure_record(
            stage.pid,
            binding.id,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_NULL, 0),
            iface.rv,
        )],
    );
    assert_eq!(
        slot_targets(&fail_engine),
        baseline_slots,
        "a failed selection admits nothing"
    );
    assert_eq!(
        skip_reasons(&fail_engine),
        baseline_skips,
        "a failed selection publishes no loss"
    );
    let tuples = &fail_engine.capture_facts.visible_history().selections;
    assert_eq!(tuples.len(), 1);
    assert_eq!(tuples[0].rv, iface.rv);
    assert!(tuples[0].result.is_none());
}

/// Case 16 (Package F, E08): the ABI shape axis. `{3,2}`, `{3,1}` and
/// `{3,0}` heap tables admit the walked prefix identically on both
/// routes; non-listed minors (`{2,39}`, `{2,41}`, `{3,3}`) admit the
/// same known prefix on both (owner-approved 2026-09-27: the live-export
/// path follows the helper's versioning rule through `spans_for`); only
/// the new major `{4,0}` refuses identically with the explicit decode
/// omission.
#[test]
fn f_e08_version_shape_matrix() {
    let build = pub_build();
    let dir = pub_tmp("f16-versions");
    let _ = &dir;
    let hooks = HookRegistry::builtin();
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    // Index 17 sits beyond the template window: no sweep aliasing can
    // cover it, so every asserted admission is publication-driven.
    for want in 0..18 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    for idx in 0..17 {
        stage.free(idx);
    }

    // The acquired known extent is complete independently of its metadata label.
    for (major, minor, version_class, walked) in [
        (3u8, 2u8, DISCOVERY_VERSION_V3_2, 104usize),
        (3, 1, DISCOVERY_VERSION_V3_1, 92),
        (3, 0, DISCOVERY_VERSION_V3_0, 92),
        (2, 39, DISCOVERY_VERSION_OTHER, 68),
        (2, 41, DISCOVERY_VERSION_OTHER, 68),
        (3, 3, DISCOVERY_VERSION_OTHER, 104),
        (4, 0, DISCOVERY_VERSION_OTHER, 68),
        (7, 231, DISCOVERY_VERSION_OTHER, 68),
    ] {
        stage.set_version(17, major, minor);
        let publish = stage.publish();
        let heap17 = publish
            .elements
            .iter()
            .find(|table| table.index == 17)
            .expect("heap 17 published")
            .clone();
        assert_eq!((heap17.major, heap17.minor), (major, minor));
        let iface = stage.gi(Some("P11Scope-MW-17"), None);
        assert_eq!(iface.rv, 0);
        assert_eq!(iface.table, heap17.addr);

        let mut element_engine = engine_over_pids(&[stage.pid]);
        drain_records(
            &mut element_engine,
            vec![element_record(stage.pid, heap17.addr, 0, 2, &hooks)],
        );
        let mut gi_engine = engine_over_pids(&[stage.pid]);
        let view = gi_engine.views[0].id();
        let object = gi_provider_object(&gi_engine);
        let binding = gi_binding(&mut gi_engine, view, object);
        drain_records(
            &mut gi_engine,
            vec![gi_record(
                stage.pid,
                binding.id,
                (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_NULL, 0),
                iface.table,
                (DISCOVERY_NAME_OTHER, version_class, iface.flags),
            )],
        );
        assert_eq!(
            slot_targets(&gi_engine),
            slot_targets(&element_engine),
            "{{{major},{minor}}}: identical admitted endpoint sets"
        );
        for (label, engine) in [("element", &element_engine), ("gi", &gi_engine)] {
            let tables: Vec<_> = engine
                .modules
                .iter()
                .flat_map(|module| &module.scanned.tables)
                .filter(|table| table.address == heap17.addr)
                .collect();
            assert_eq!(tables.len(), 1, "{label} {{{major},{minor}}}: one instance");
            assert_eq!(tables[0].version, (major, minor));
            assert_eq!(tables[0].walk, "full");
            assert_eq!(
                tables[0].entries.len(),
                walked,
                "{label} {{{major},{minor}}}: the walked prefix only"
            );
        }
        assert_count_only(&gi_engine);
    }
}

/// Case 17 (Package F, E13): the first-call gap. Calls issued before the
/// publication is capture-ready are missed with an explicit coverage
/// boundary; calls after ready are covered. The trigger-to-ready
/// lowering latency is measured and reported — never promised as zero.
#[test]
fn f_e13_first_call_gap_and_precapture_boundary() {
    let build = pub_build();
    let dir = pub_tmp("f17-firstcall");
    let _ = &dir;
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    // Index 17 sits beyond the template window: no sweep aliasing can
    // cover it, so every observation here is publication-driven.
    for want in 0..18 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    for idx in 0..17 {
        stage.free(idx);
    }
    let maps = MapLite::snapshot(stage.pid);
    let publish = stage.publish();
    let heap17 = publish
        .elements
        .iter()
        .find(|table| table.index == 17)
        .expect("heap 17 published")
        .clone();
    // Five pre-capture calls: the observer is not ready, so these are
    // outside any capture boundary by construction.
    for ord in EX_ORDS {
        assert_eq!(stage.call(17, ord as usize, 1), 0);
    }

    // The capture starts now.
    let mut engine = engine_over_pids(&[stage.pid]);
    for ord in EX_ORDS {
        let (path, offset, _) = MapLite::file_target(&maps, heap17.entries[ord as usize].0);
        assert!(
            !slot_targets(&engine).contains(&(path.clone(), offset)),
            "idx17 ord{ord} misses before its publication is ready"
        );
    }

    // Mid-capture publication through C_GetInterface becomes ready here.
    let iface = stage.gi(Some("P11Scope-MW-17"), None);
    assert_eq!(iface.rv, 0);
    assert_eq!(iface.table, heap17.addr);
    let view = engine.views[0].id();
    let object = gi_provider_object(&engine);
    let binding = gi_binding(&mut engine, view, object);
    let record = gi_record(
        stage.pid,
        binding.id,
        (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_NULL, 0),
        iface.table,
        (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_V3_2, iface.flags),
    );
    let hook_ts_ns = record.hook_ts_ns;
    assert_ne!(hook_ts_ns, 0, "the trigger carries factory-return time");
    let drain_started = Instant::now();
    drain_records(&mut engine, vec![record]);
    let drain_wall = drain_started.elapsed();
    let ready_ns = crate::attach::monotonic_ns().expect("monotonic ready time");
    assert!(
        ready_ns >= hook_ts_ns,
        "ready cannot precede the factory return that triggered it"
    );
    eprintln!(
        "f17-firstcall: trigger-to-ready lowering+admission: {} ns (hook->ready), drain wall {drain_wall:?}",
        ready_ns - hook_ts_ns,
    );
    for ord in EX_ORDS {
        let (path, offset, _) = MapLite::file_target(&maps, heap17.entries[ord as usize].0);
        assert!(
            slot_targets(&engine).contains(&(path.clone(), offset)),
            "idx17 ord{ord} is covered once its publication is ready"
        );
    }
    // Post-ready calls land on covered targets.
    for ord in EX_ORDS {
        assert_eq!(stage.call(17, ord as usize, 2), 0);
        let (path, offset, _) = MapLite::file_target(&maps, heap17.entries[ord as usize].0);
        assert!(
            slot_targets(&engine).contains(&(path, offset)),
            "idx17 ord{ord} post-ready calls are covered"
        );
    }
    assert_count_only(&engine);
}

/// Case 18 (Package F, E15/E21): malicious table entries refuse
/// identically on both routes with the explicit decode omission — a
/// poisoned table admits nothing, not even a prefix. A NULL hole is the
/// control: holes admit identically on both routes.
#[test]
fn f_e15_partial_tables_retain_valid_targets() {
    let build = pub_build();
    let hooks = HookRegistry::builtin();
    // Modes: 1 unmapped, 2 file-backed provider data, 3 heap data.
    for mode in [1u32, 2, 3] {
        let dir = pub_tmp(&format!("f18-poison-{mode}"));
        let _ = &dir;
        let mut stage = StageChild::spawn(&build.workload, &build.provider);
        // Index 17 sits beyond the template window: the live result,
        // rather than sweep aliasing, must admit its healthy ordinals.
        for want in 0..18 {
            let (idx, _) = stage.alloc(0, -1);
            assert_eq!(idx, want);
        }
        for idx in 0..17 {
            stage.free(idx);
        }
        stage.poke(17, 5, mode);
        let maps = MapLite::snapshot(stage.pid);
        let publish = stage.publish();
        let heap17 = publish
            .elements
            .iter()
            .find(|table| table.index == 17)
            .expect("heap 17 published")
            .clone();
        let iface = stage.gi(Some("P11Scope-MW-17"), None);
        assert_eq!(iface.rv, 0, "the factory still returns the table");

        let mut element_engine = engine_over_pids(&[stage.pid]);
        let element_baseline = slot_targets(&element_engine);
        drain_records(
            &mut element_engine,
            vec![element_record(stage.pid, heap17.addr, 0, 2, &hooks)],
        );
        let mut gi_engine = engine_over_pids(&[stage.pid]);
        let gi_baseline = slot_targets(&gi_engine);
        let view = gi_engine.views[0].id();
        let object = gi_provider_object(&gi_engine);
        let binding = gi_binding(&mut gi_engine, view, object);
        drain_records(
            &mut gi_engine,
            vec![gi_record(
                stage.pid,
                binding.id,
                (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_NULL, 0),
                iface.table,
                (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_V3_2, iface.flags),
            )],
        );
        let valid: std::collections::BTreeSet<_> = heap17
            .entries
            .iter()
            .enumerate()
            .filter(|(ordinal, _)| *ordinal != 5)
            .map(|(_, (target, _))| {
                let (path, offset, _) = MapLite::file_target(&maps, *target);
                (path, offset)
            })
            .collect();
        assert!(
            valid
                .iter()
                .any(|target| !element_baseline.contains(target))
        );
        assert!(valid.iter().any(|target| !gi_baseline.contains(target)));
        for (label, engine) in [("element", &element_engine), ("GI", &gi_engine)] {
            assert!(
                valid.is_subset(&slot_targets(engine)),
                "mode {mode}: {label} retains every independently valid target; version={}.{} physical={} slots={} missing={} reasons={:?}",
                heap17.major,
                heap17.minor,
                heap17.entries.len(),
                slot_targets(engine).len(),
                valid.difference(&slot_targets(engine)).count(),
                skip_reasons(engine),
            );
            let table = engine
                .modules
                .iter()
                .flat_map(|module| &module.scanned.tables)
                .find(|table| table.address == heap17.addr)
                .expect("the partial acquired table remains visible");
            assert_eq!(table.entries.len(), heap17.entries.len() - 1);
            assert_eq!(table.unpinned.len(), 1);
            assert_eq!(table.walk, "known_prefix");
        }
    }

    // Control: a NULL hole is not poison — both routes admit the table
    // identically, minus the hole.
    let dir = pub_tmp("f18-hole");
    let _ = &dir;
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..18 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    for idx in 0..17 {
        stage.free(idx);
    }
    stage.poke(17, 5, 0);
    let maps = MapLite::snapshot(stage.pid);
    let publish = stage.publish();
    let heap17 = publish
        .elements
        .iter()
        .find(|table| table.index == 17)
        .expect("heap 17 published")
        .clone();
    assert_eq!(heap17.entries[5].0, 0, "ordinal 5 is a NULL hole");
    let iface = stage.gi(Some("P11Scope-MW-17"), None);
    assert_eq!(iface.rv, 0);
    let mut element_engine = engine_over_pids(&[stage.pid]);
    drain_records(
        &mut element_engine,
        vec![element_record(stage.pid, heap17.addr, 0, 2, &hooks)],
    );
    let mut gi_engine = engine_over_pids(&[stage.pid]);
    let view = gi_engine.views[0].id();
    let object = gi_provider_object(&gi_engine);
    let binding = gi_binding(&mut gi_engine, view, object);
    drain_records(
        &mut gi_engine,
        vec![gi_record(
            stage.pid,
            binding.id,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_NULL, 0),
            iface.table,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_V3_2, iface.flags),
        )],
    );
    assert_eq!(
        slot_targets(&gi_engine),
        slot_targets(&element_engine),
        "hole: identical admitted endpoint sets"
    );
    let (path, offset, _) = MapLite::file_target(&maps, heap17.entries[0].0);
    assert!(
        slot_targets(&gi_engine).contains(&(path, offset)),
        "hole: healthy ordinals still admit"
    );
    assert_count_only(&gi_engine);
}

/// Case 19 (Package F, E15): a forged exact-standard name class on a
/// `C_GetInterface` result supplies no semantic or selection authority.
/// Admission still rests on byte validation and names come from the catalog.
/// No selection claim authorizes a heap table. SYNTHETIC record: no fixture
/// interface is exact-named.
#[test]
fn f_e15_forged_exact_name_stays_count_only() {
    let build = pub_build();
    let dir = pub_tmp("f19-forged");
    let _ = &dir;
    let hooks = HookRegistry::builtin();
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..18 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    for idx in 0..17 {
        stage.free(idx);
    }
    let maps = MapLite::snapshot(stage.pid);
    let publish = stage.publish();
    let heap17 = publish
        .elements
        .iter()
        .find(|table| table.index == 17)
        .expect("heap 17 published")
        .clone();

    let mut element_engine = engine_over_pids(&[stage.pid]);
    drain_records(
        &mut element_engine,
        vec![element_record(stage.pid, heap17.addr, 0, 2, &hooks)],
    );
    let mut gi_engine = engine_over_pids(&[stage.pid]);
    let view = gi_engine.views[0].id();
    let object = gi_provider_object(&gi_engine);
    let binding = gi_binding(&mut gi_engine, view, object);
    drain_records(
        &mut gi_engine,
        vec![gi_record_with_prefix(
            stage.pid,
            binding.id,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_NULL, 0),
            &heap17,
            DISCOVERY_VERSION_V3_2,
            0,
        )],
    );
    // Both sources admit the same verified endpoints. The synthetic standard
    // class can supply ordinary catalog names, while opaque names stay unknown;
    // neither source gains semantic or selection authority from that class.
    assert_eq!(
        slot_targets(&gi_engine),
        slot_targets(&element_engine),
        "forged exact name: identical endpoint sets",
    );
    for ordinal in EX_ORDS {
        let (path, offset, _) = MapLite::file_target(&maps, heap17.entries[ordinal as usize].0);
        assert_eq!(
            actual_slot_names(&gi_engine)[&(path.clone(), offset)],
            vec![
                pkcs11_module::function_name(ordinal as usize)
                    .unwrap()
                    .to_string()
            ]
        );
        assert_eq!(
            actual_slot_names(&element_engine)[&(path, offset)],
            vec!["unknown".to_string()]
        );
    }
    assert_instance_entries(&gi_engine, &maps, &heap17, true);
    // ... and no selection claim authorizes the heap table either: the
    // same-object authority guard holds against the forged class.
    assert!(
        gi_engine.selection_claims.is_empty(),
        "no selection claim from a forged name class"
    );
    let tuples = &gi_engine.capture_facts.visible_history().selections;
    assert_eq!(tuples.len(), 1);
    assert_ne!(
        tuples[0].authority,
        SelectionAuthority::SelectionCountOnly,
        "the forged class authorizes no count-only claim"
    );
    assert_count_only(&gi_engine);
}

/// True when `needle` occurs in `haystack` bounded on both sides by a
/// character outside `alphabet` or by the string edge.
fn contains_token(haystack: &str, needle: &str, alphabet: impl Fn(char) -> bool) -> bool {
    if needle.is_empty() {
        return false;
    }
    haystack.match_indices(needle).any(|(start, _)| {
        let before_ok = haystack[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !alphabet(c));
        let after_ok = haystack[start + needle.len()..]
            .chars()
            .next()
            .is_none_or(|c| !alphabet(c));
        before_ok && after_ok
    })
}

/// True when `addr` leaks into `haystack`: its hex or decimal rendering
/// appears as a standalone token. Hex is bounded by non-hexdigits, so a
/// short canary inside a longer hex run (a digest, another address) is
/// not mistaken for a leak; decimal is bounded by non-alphanumerics, so
/// it also stays quiet inside identifiers. A genuinely printed address —
/// always standalone in structured output — still matches.
/// Length-agnostic: short fixture addresses stay unambiguous without a
/// length floor.
fn canary_address_leaked(haystack: &str, addr: u64) -> bool {
    let hex = format!("{addr:x}");
    let dec = format!("{addr}");
    contains_token(haystack, &hex, |c: char| c.is_ascii_hexdigit())
        || contains_token(haystack, &dec, |c: char| c.is_ascii_alphanumeric())
}

#[test]
fn canary_matcher_ignores_substrings_and_catches_standalone_leaks() {
    // A short Fedora-style canary (7 hex digits) inside longer runs is
    // not a leak ...
    let short = 0x1234567u64;
    let haystack = "digest 0001234567ff count 12345670 offset 0x12345678";
    assert!(
        !canary_address_leaked(haystack, short),
        "a short canary inside longer runs stays quiet"
    );
    // ... but standalone in either rendering is.
    assert!(canary_address_leaked(
        &format!("table {short:x} end"),
        short
    ));
    assert!(canary_address_leaked(&format!("table {short} end"), short));
    assert!(canary_address_leaked(&format!("\"table\":{short}"), short));
    assert!(canary_address_leaked(&format!("0x{short:x}"), short));
}

#[test]
fn canary_matcher_stays_quiet_on_realistic_output_with_short_addresses() {
    // Forced short addresses (Fedora prints fewer than 8 hex digits):
    // realistic selection/slot output without a leak stays clean, and
    // an injected leak in either rendering is caught.
    let addrs = [0x1234567u64, 0xabcdefu64, 0x10000u64];
    let selection = r#"{"providers":[{"coverage":"observed","count":17}],"tuples":[{"rv":0,"count":2}],"selection_truncated":false}"#;
    let slots = r#"[Slot { index: 17, descriptor_index: 0, object: PinnedObjectId(3), object_path: "/owned-provider.so", file_offset: 128 }]"#;
    for addr in addrs {
        assert!(
            !canary_address_leaked(selection, addr),
            "selection clean for {addr:x}"
        );
        assert!(
            !canary_address_leaked(slots, addr),
            "slots clean for {addr:x}"
        );
        let hex_leak = format!(r#"{{"table":"{addr:x}"}}"#);
        assert!(
            canary_address_leaked(&hex_leak, addr),
            "hex leak caught for {addr:x}"
        );
        let dec_leak = format!(r#"{{"table":{addr}}}"#);
        assert!(
            canary_address_leaked(&dec_leak, addr),
            "decimal leak caught for {addr}"
        );
    }
}

/// Case 20 (Package F, E21): nothing a `C_GetInterface` publication
/// admits exposes raw userspace pointers on a public surface — neither
/// the selection projection nor the admitted slot inventory.
#[test]
fn f_e21_gi_public_output_carries_no_raw_pointers() {
    let build = pub_build();
    let dir = pub_tmp("f20-privacy");
    let _ = &dir;
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    // Index 17 sits beyond the template window, so the asserted
    // admission is genuinely publication-driven, never sweep-aliased.
    for want in 0..18 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    for idx in 0..17 {
        stage.free(idx);
    }
    let maps = MapLite::snapshot(stage.pid);
    let publish = stage.publish();
    let heap17 = publish
        .elements
        .iter()
        .find(|table| table.index == 17)
        .expect("heap 17 published")
        .clone();
    let iface = stage.gi(Some("P11Scope-MW-17"), None);
    assert_eq!(iface.rv, 0);
    assert_eq!(iface.table, heap17.addr);

    let mut gi_engine = engine_over_pids(&[stage.pid]);
    let view = gi_engine.views[0].id();
    let object = gi_provider_object(&gi_engine);
    let binding = gi_binding(&mut gi_engine, view, object);
    drain_records(
        &mut gi_engine,
        vec![gi_record(
            stage.pid,
            binding.id,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_NULL, 0),
            iface.table,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_V3_2, iface.flags),
        )],
    );
    // The publication admitted (or there is nothing to protect).
    let (path, offset, _) = MapLite::file_target(&maps, heap17.entries[0].0);
    assert!(
        slot_targets(&gi_engine).contains(&(path, offset)),
        "GI publication admits before privacy is assessed"
    );
    let selection_json =
        serde_json::to_string(&gi_engine.interface_selection()).expect("selection serializes");
    assert!(
        !canary_address_leaked(&selection_json, heap17.addr),
        "the selection projection carries no table address"
    );
    let slots_debug = format!("{:?}", gi_engine.plan().slots);
    assert!(
        !canary_address_leaked(&slots_debug, heap17.addr),
        "the slot inventory carries no table address"
    );
    // Entry pointers stay private too: every printed entry address is
    // absent from both public surfaces.
    for (addr, _) in heap17.entries.iter().take(8) {
        assert!(
            !canary_address_leaked(&selection_json, *addr),
            "entry {addr:x} stays out of the selection projection"
        );
        assert!(
            !canary_address_leaked(&slots_debug, *addr),
            "entry {addr:x} stays out of the slot inventory"
        );
    }
}

#[test]
fn ambiguous_factory_ownership_keeps_verified_code_targets_count_only() {
    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/provider-compatibility.c");
    let libraries: Vec<_> = ["first.so", "second.so"]
        .iter()
        .map(|name| {
            let library = dir.path().join(name);
            assert!(
                Command::new("cc")
                    .args([
                        "-shared",
                        "-fPIC",
                        "-std=c11",
                        "-O0",
                        "-DCOMPAT_EMPTY_FACTORY"
                    ])
                    .arg(&fixture)
                    .arg("-o")
                    .arg(&library)
                    .status()
                    .unwrap()
                    .success()
            );
            library
        })
        .collect();
    let source = dir.path().join("loader.c");
    std::fs::write(
        &source,
        r#"
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    (void)argc;
    void *a = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    void *b = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
    if (!a || !b) return 1;
    uint64_t *words = calloc(69, sizeof(uint64_t));
    if (!words) return 2;
    words[0] = 0x2802;
    words[1] = (uintptr_t)dlsym(a, "C_Initialize");
    words[68] = (uintptr_t)dlsym(b, "C_WaitForSlotEvent");
    void (*set)(void *) = dlsym(a, "compatibility_set_table");
    unsigned long (*get)(void **) = dlsym(a, "C_GetFunctionList");
    if (!set || !get || !words[1] || !words[68]) return 3;
    set(words);
    void *table = 0;
    if (get(&table) || table != words) return 4;
    printf("%p %p %p\n", table, (void *)words[1], (void *)words[68]);
    fflush(stdout);
    char byte;
    (void)read(STDIN_FILENO, &byte, 1);
    return 0;
}
"#,
    )
    .unwrap();
    let loader = dir.path().join("loader");
    assert!(
        Command::new("cc")
            .arg(&source)
            .arg("-ldl")
            .arg("-o")
            .arg(&loader)
            .status()
            .unwrap()
            .success()
    );
    let mut child = ChildGuard(
        Command::new(&loader)
            .args(&libraries)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let values: Vec<_> = line.split_whitespace().map(parse_hex_addr).collect();
    assert_eq!(values.len(), 3);
    let pid = child.0.id();
    let maps = MapLite::snapshot(pid);
    let mut table = TablePrint {
        index: 0,
        addr: values[0],
        major: 2,
        minor: 40,
        nentry: 68,
        entries: vec![(0, String::new()); 68],
    };
    table.entries[0].0 = values[1];
    table.entries[67].0 = values[2];
    let mut engine = engine_over_pids(&[pid]);
    let expected: std::collections::BTreeSet<_> = values[1..]
        .iter()
        .map(|address| {
            let (path, offset, _) = MapLite::file_target(&maps, *address);
            (path, offset)
        })
        .collect();
    assert_eq!(expected.len(), 2, "two real target-code objects");
    drain_records(
        &mut engine,
        vec![gfl_record(pid, &table, &HookRegistry::builtin())],
    );
    assert!(expected.is_subset(&slot_targets(&engine)));
    assert_count_only(&engine);
    for slot in &engine.plan().slots {
        assert!(
            slot.names.iter().all(|name| name == "unknown"),
            "uncertain provider/API names stay unknown"
        );
    }
    let observations: Vec<_> = engine
        .modules
        .iter()
        .flat_map(|module| &module.scanned.tables)
        .filter(|observed| observed.address == values[0])
        .collect();
    assert_eq!(observations.len(), 2);
    assert!(observations.iter().all(|observed| !observed.live_return
        && !observed.manifest_supported
        && observed.file_offset.is_none()));
    assert!(
        skip_reasons(&engine)
            .iter()
            .any(|(_, reason)| reason.contains("uncertain provider ownership"))
    );
}
