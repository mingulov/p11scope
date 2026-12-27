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
        // `-I tests/fixtures` serves the shared `pkcs11-types.h` the
        // multi-wrapper and legacy-static fixtures include.
        let common = [
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fPIC",
            "-I",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures"),
        ];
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
    use scopekit_elf::SymbolFact;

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
    let hook_id = engine.inputs.hooks.id("C_GetInterface").expect("builtin hook id");
    let mut binding = engine
        .selection_binding_candidate(context, view, object, 0, hook_id, module)
        .expect("mint test selection binding");
    binding.attached = true;
    engine.selection.selection_bindings.insert(binding.id, binding);
    binding
}

/// The pinned provider object: the one scanned module exporting
/// `C_GetInterface` (unique to the provider in these tests).
fn gi_provider_object(engine: &Engine) -> PinnedObjectId {
    let mut objects = engine.publish.modules.iter().filter_map(|module| {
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
        .publish.counters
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
