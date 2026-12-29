//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: tests/module_only_cli.rs
//! "Every call of the library you name is counted": one cell per library and
//! way of naming it, each run with `run`, `profile --system` and
//! `trace --system` against a program that writes down what it called.
//!
//! A cell passes only when every capture counted exactly what the program
//! made, each call under its function's name. Today's misses (KI-68) are recorded as a typed known-failing branch,
//! and only in their exact shape: the capture worked, nothing was counted
//! that was not made, and the report said it is partial. Anything else fails.
//!
//! `P11SCOPE_MODULE_ONLY_FULL=1` adds the two slower kinds of program,
//! `P11SCOPE_MODULE_ONLY_TABLE=<file>` appends one line per capture, and
//! `P11SCOPE_MODULE_ONLY_OBSERVER=<p11scope>` measures another build.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::harness::{
    bin, function_calls, record_sha256, softhsm_path, spawn_capture_of, verdict_causes, wait_ready,
};

/// C_GetInfo and C_GetSlotList each, so a program makes 2 * ROUNDS + 3 calls.
const ROUNDS: u64 = 20;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Library {
    OnlyGetFunctionList,
    OnlyGetInterface,
    OnlyGetInterfaceList,
    OnlyNssNames,
    ExportsAll,
    HeapTable,
    TableIntoUnlisted,
    SoftHsm,
    NssSoftokn,
    Kryoptic,
    OpenSc,
    P11KitProxy,
}

#[derive(Clone, Copy)]
pub enum Naming {
    /// `--module-only X`
    ModuleOnly,
    /// `--module X`
    Module,
    /// `--module X --prearm-module X`
    ModulePrearm,
}

#[derive(Clone, Copy, PartialEq)]
enum Capture {
    Run,
    Profile,
    Trace,
}

/// When the program loads the library and how long it lives, in ms.
#[derive(Clone, Copy)]
struct Program {
    label: &'static str,
    delay: u32,
    life: u32,
}

const SHORT: Program = Program {
    label: "short",
    delay: 0,
    life: 200,
};
const AT_ONCE: Program = Program {
    label: "at-once",
    delay: 0,
    life: 1500,
};
const LATER: Program = Program {
    label: "later",
    delay: 2000,
    life: 3500,
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/module-only")
        .join(name)
}

fn gcc(args: &[&str], out: &Path, source: &str, libs: &[&str]) {
    let done = Command::new("gcc")
        .args(["-O2", "-Wno-cast-function-type", "-fno-ipa-icf"])
        .args(args)
        .arg("-o")
        .arg(out)
        .arg(fixture(source))
        .args(libs)
        .output()
        .expect("execute gcc");
    assert!(
        done.status.success(),
        "gcc {source}: {}",
        String::from_utf8_lossy(&done.stderr)
    );
}

/// The installed library (Fedora and Debian paths); never a skip.
fn installed(candidates: &[&str]) -> PathBuf {
    candidates
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
        .unwrap_or_else(|| panic!("library not installed (probed {candidates:?})"))
}

/// A copy of its own, with trailing bytes that no other file has: under
/// `--system` only this cell's program can be counted for it.
fn own_copy(source: &Path, dir: &Path, name: &str) -> PathBuf {
    use std::io::Write as _;
    let copy = dir.join(name);
    std::fs::copy(source, &copy).expect("copy library");
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&copy)
        .expect("open copy");
    let nonce = dir.as_os_str().as_encoded_bytes();
    file.write_all(nonce).expect("make the copy unique");
    copy
}

/// Everything a cell needs to run the program against one library.
struct Setup {
    library: PathBuf,
    /// The second library that `TableIntoUnlisted` leads into.
    unlisted: Option<PathBuf>,
    entry: &'static str,
    params: Option<&'static str>,
    env: Vec<(&'static str, PathBuf)>,
    program: PathBuf,
    work: PathBuf,
    dir: PathBuf,
}

fn setup(kind: Library, dir: &Path) -> Setup {
    use Library::{
        ExportsAll, HeapTable, Kryoptic, NssSoftokn, OnlyGetFunctionList, OnlyGetInterface,
        OnlyGetInterfaceList, OnlyNssNames, OpenSc, P11KitProxy, SoftHsm, TableIntoUnlisted,
    };
    use std::os::unix::fs::PermissionsExt as _;
    // `run` starts the program as the invoking user: it must reach the
    // files, and write its ledger.
    let mode = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("mode")
    };
    let work = dir.join("work");
    std::fs::create_dir(&work).expect("work dir");
    mode(dir, 0o711);
    mode(&work, 0o777);
    let program = dir.join("program");
    gcc(&[], &program, "program.c", &["-ldl"]);
    let library = dir.join("libmade.so");
    let made = |defines: &[&str]| {
        let mut args = vec!["-shared", "-fPIC"];
        args.extend_from_slice(defines);
        gcc(&args, &library, "provider.c", &[]);
    };
    let mut setup = Setup {
        library: library.clone(),
        unlisted: None,
        entry: "C_GetFunctionList",
        params: None,
        env: Vec::new(),
        program,
        work: work.clone(),
        dir: dir.to_path_buf(),
    };
    match kind {
        OnlyGetFunctionList => made(&["-DEXPORT_GFL"]),
        OnlyGetInterface => {
            made(&["-DEXPORT_GI"]);
            setup.entry = "C_GetInterface";
        }
        OnlyGetInterfaceList => {
            made(&["-DEXPORT_GIL"]);
            setup.entry = "C_GetInterfaceList";
        }
        OnlyNssNames => {
            made(&["-DEXPORT_NSS"]);
            setup.entry = "NSC_GetFunctionList";
        }
        ExportsAll => made(&["-DEXPORT_ALL"]),
        HeapTable => made(&["-DEXPORT_GFL", "-DHEAP_TABLE"]),
        TableIntoUnlisted => {
            let other = dir.join("libsecond.so");
            gcc(
                &["-shared", "-fPIC", "-DBACKEND", "-Wl,-soname,libsecond.so"],
                &other,
                "provider.c",
                &[],
            );
            let link = format!("-L{}", dir.display());
            gcc(
                &["-shared", "-fPIC", "-DEXPORT_GFL", "-DFORWARD"],
                &library,
                "provider.c",
                &[&link, "-lsecond", "-Wl,-rpath,$ORIGIN"],
            );
            setup.unlisted = Some(other);
        }
        SoftHsm => {
            setup.library = own_copy(&softhsm_path(), dir, "libown-softhsm2.so");
            let tokens = work.join("tokens");
            std::fs::create_dir(&tokens).expect("token dir");
            mode(&tokens, 0o777);
            let conf = dir.join("softhsm2.conf");
            std::fs::write(
                &conf,
                format!("directories.tokendir = {}\n", tokens.display()),
            )
            .expect("token conf");
            setup.env.push(("SOFTHSM2_CONF", conf));
        }
        NssSoftokn => {
            let source = installed(&[
                "/usr/lib/x86_64-linux-gnu/nss/libsoftokn3.so",
                "/usr/lib/x86_64-linux-gnu/libsoftokn3.so",
                "/usr/lib64/libsoftokn3.so",
            ]);
            setup.library = own_copy(&source, dir, "libown-softokn3.so");
            setup.params = Some(
                "configdir='' certPrefix='' keyPrefix='' secmod='' \
                 flags=noCertDB,noModDB,forceOpen,optimizeSpace",
            );
        }
        Kryoptic => {
            let source = installed(&[
                "/usr/lib64/pkcs11/libkryoptic_pkcs11.so",
                "/usr/lib/x86_64-linux-gnu/pkcs11/libkryoptic_pkcs11.so",
            ]);
            setup.library = own_copy(&source, dir, "libown-kryoptic.so");
            setup.env.push(("KRYOPTIC_CONF", work.join("token.sql")));
        }
        OpenSc => {
            let source = installed(&[
                "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",
                "/usr/lib64/pkcs11/opensc-pkcs11.so",
            ]);
            setup.library = own_copy(&source, dir, "libown-opensc.so");
        }
        P11KitProxy => {
            let source = installed(&[
                "/usr/lib/x86_64-linux-gnu/p11-kit-proxy.so",
                "/usr/lib64/p11-kit-proxy.so",
            ]);
            setup.library = own_copy(&source, dir, "libown-p11-kit-proxy.so");
        }
    }
    setup
}

/// Calls by function, `NSC_`/`FC_` names read as the `C_` function they are.
fn by_function(calls: impl IntoIterator<Item = (String, u64)>) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for (name, count) in calls {
        let name = name
            .strip_prefix("NS")
            .or_else(|| name.strip_prefix('F'))
            .filter(|rest| rest.starts_with("C_"))
            .map_or_else(|| name.clone(), str::to_string);
        *out.entry(name).or_insert(0) += count;
    }
    out
}

fn observer() -> Command {
    Command::new(std::env::var_os("P11SCOPE_MODULE_ONLY_OBSERVER").map_or_else(bin, PathBuf::from))
}

/// What one capture showed beside what the program made.
struct Outcome {
    made: BTreeMap<String, u64>,
    counted: BTreeMap<String, u64>,
    partial: bool,
    names_unlisted: bool,
    said: String,
}

fn capture(setup: &Setup, naming: Naming, how: Capture, program: Program, seq: usize) -> Outcome {
    let library = setup.library.to_str().expect("utf8 library");
    let ledger = setup.work.join(format!("ledger-{seq}"));
    let out = setup.dir.join(format!("out-{seq}"));
    let mut command_line = vec![
        setup.program.to_str().expect("utf8").to_string(),
        library.to_string(),
        setup.entry.to_string(),
        program.delay.to_string(),
        program.life.to_string(),
        ROUNDS.to_string(),
        ledger.to_str().expect("utf8").to_string(),
    ];
    command_line.extend(setup.params.map(str::to_string));

    let mut args = vec![
        match how {
            Capture::Run => "run",
            Capture::Profile => "profile",
            Capture::Trace => "trace",
        }
        .to_string(),
    ];
    if how != Capture::Run {
        args.push("--system".into());
    }
    let options: &[&str] = match naming {
        Naming::ModuleOnly => &["--module-only"],
        Naming::Module => &["--module"],
        Naming::ModulePrearm => &["--module", "--prearm-module"],
    };
    for option in options {
        args.extend([option.to_string(), library.to_string()]);
    }
    args.extend(["-o".into(), out.to_str().expect("utf8").to_string()]);

    let mut observed = observer();
    for (name, value) in &setup.env {
        observed.env(name, value);
    }
    let mut session;
    if how == Capture::Run {
        args.push("--".into());
        args.extend(command_line);
        session = spawn_capture_of(observed, &args, None);
    } else {
        session = spawn_capture_of(observed, &args, None);
        wait_ready(&mut session);
        let mut child = Command::new(&command_line[0]);
        child
            .args(&command_line[1..])
            .stdin(Stdio::null())
            .envs(setup.env.iter().map(|(n, v)| (*n, v)));
        let status = child.status().expect("run the program");
        assert!(status.success(), "program: {status:?}");
        // A sighting that comes after the program ended still gets its turn.
        std::thread::sleep(std::time::Duration::from_secs(1));
        session.interrupt();
    }
    let status = session.wait_expect("capture");
    let stderr = session.read_available();
    assert!(status.success(), "capture: {status:?}: {stderr}");

    let line = std::fs::read_to_string(&ledger).expect("the program wrote its ledger");
    let made = by_function(
        line.strip_prefix("LEDGER ")
            .expect("ledger line")
            .split_whitespace()
            .map(|pair| {
                let (name, count) = pair.split_once('=').expect("ledger pair");
                (name.to_string(), count.parse().expect("ledger count"))
            }),
    );
    let report = std::fs::read_to_string(&out).expect("the report");
    let second = setup.unlisted.as_ref().and_then(|path| path.file_name());
    let second = second.map(|name| name.to_string_lossy().into_owned());
    if how == Capture::Trace {
        let counted = by_function(report.lines().filter_map(|line| {
            let (before, _) = line.split_once(" -> ")?;
            Some((before.rsplit(' ').next()?.to_string(), 1))
        }));
        let coverage = report
            .lines()
            .find(|line| line.starts_with("coverage:"))
            .expect("a coverage line");
        return Outcome {
            made,
            counted,
            partial: coverage.starts_with("coverage: partial"),
            names_unlisted: second.is_some_and(|name| report.contains(&name)),
            said: coverage.to_string(),
        };
    }
    let json: serde_json::Value = serde_json::from_str(&report).expect("report is JSON");
    let evidence = &json["evidence"];
    let mut counted = BTreeMap::new();
    let records = evidence["discovery"].as_array().expect("discovery");
    if let Some(record) = records.iter().find(|r| r["path"] == library) {
        counted = by_function(function_calls(&json, record_sha256(record)));
    }
    let skipped = evidence["modules_skipped"].as_array().expect("skipped");
    let mut said: Vec<String> = skipped
        .iter()
        .map(|row| {
            let name = row["name"].as_str().unwrap_or("?");
            let name = Path::new(name)
                .file_name()
                .map_or(name.into(), |n| n.to_string_lossy());
            format!("{name}: {}", row["reason"].as_str().unwrap_or("?"))
        })
        .collect();
    said.push(format!("causes {:?}", verdict_causes(&json)));
    Outcome {
        made,
        counted,
        partial: evidence["completeness"] == "PARTIAL",
        names_unlisted: second
            .is_some_and(|name| skipped.iter().any(|row| row.to_string().contains(&name))),
        said: said.join("; "),
    }
}

/// Run one cell: every command (and, in full, every kind of program).
pub fn cell(name: &str, kind: Library, naming: Naming) {
    let dir = tempfile::tempdir().expect("cell dir");
    let setup = setup(kind, dir.path());
    let full = std::env::var_os("P11SCOPE_MODULE_ONLY_FULL").is_some();
    let programs: &[Program] = if full {
        &[SHORT, AT_ONCE, LATER]
    } else {
        &[SHORT]
    };
    let mut missed = Vec::new();
    let mut nameless = Vec::new();
    let mut unnamed = Vec::new();
    let mut wrong = Vec::new();
    let mut seq = 0;
    for (how, command) in [
        (Capture::Run, "run"),
        (Capture::Profile, "profile"),
        (Capture::Trace, "trace"),
    ] {
        for program in programs {
            seq += 1;
            let seen = capture(&setup, naming, how, *program, seq);
            // Only the functions that stay in the listed file are its calls.
            let mut expected = seen.made.clone();
            // With `--module-only` nothing but the listed file is hooked. With
            // `--module` the calls through its table may be counted as its own;
            // else they are left out and the other library is named.
            let left_out = kind == Library::TableIntoUnlisted
                && (matches!(naming, Naming::ModuleOnly) || seen.counted != seen.made);
            if left_out {
                expected.retain(|function, _| function == "C_GetFunctionList");
            }
            // Calls into the other library are never silently lost either.
            let silent = seen.counted != seen.made && !seen.partial;
            let total = |map: &BTreeMap<String, u64>| map.values().sum::<u64>();
            let case = format!(
                "{name} {command} {}: counted {} of {}",
                program.label,
                total(&seen.counted),
                total(&expected)
            );
            eprintln!(
                "{case}; partial={}; named={}; {}",
                seen.partial, seen.names_unlisted, seen.said
            );
            if let Some(table) = std::env::var_os("P11SCOPE_MODULE_ONLY_TABLE") {
                use std::io::Write as _;
                let mut file = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(table)
                    .expect("table file");
                writeln!(
                    file,
                    "{name}\t{command}\t{}\t{}\t{}\t{}\t{}\t{}",
                    program.label,
                    total(&seen.counted),
                    total(&expected),
                    seen.partial,
                    seen.names_unlisted,
                    seen.said
                )
                .expect("table line");
            }
            // A call that is counted without its function's name.
            let too_much = total(&seen.counted) > total(&expected)
                || seen.counted.iter().any(|(function, count)| {
                    !["unknown", "(unnamed)"].contains(&function.as_str())
                        && expected.get(function).is_none_or(|made| count > made)
                });
            if too_much || silent {
                wrong.push(format!("{case}: {:?} for {expected:?}", seen.counted));
            } else if total(&seen.counted) < total(&expected) {
                missed.push(case);
            } else if seen.counted != expected {
                nameless.push(case);
            } else if left_out && !seen.names_unlisted {
                unnamed.push(case);
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "more than made, or a silent loss: {wrong:#?}"
    );
    let branch = if !missed.is_empty() {
        "calls_missing"
    } else if !nameless.is_empty() {
        "calls_unnamed"
    } else if !unnamed.is_empty() {
        "second_library_unnamed"
    } else {
        return;
    };
    record_known_failure(name, branch);
    panic!("{branch}: {missed:#?} {nameless:#?} {unnamed:#?}");
}

/// The typed record that the cell runner and the known-failing list judge.
fn record_known_failure(cell: &str, branch: &str) {
    let (Some(path), Ok(run_id)) = (
        std::env::var_os("P11SCOPE_TYPED_FAILURE_PATH"),
        std::env::var("P11SCOPE_TYPED_FAILURE_RUN_ID"),
    ) else {
        return;
    };
    let record = serde_json::json!({
        "cell": cell,
        "run_id": run_id,
        "signature": {"cell": cell, "branch": branch},
    });
    std::fs::write(path, record.to_string()).expect("typed failure record");
}
