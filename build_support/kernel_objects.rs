//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The table of the kernel objects: what each is built from and where it goes.
//! A new object, or a property of one, is a line here and nowhere else.

use super::{clang, clang_resolve};
use sha2::{Digest, Sha256};
use std::{
    env,
    ffi::OsString,
    os::unix::{
        ffi::OsStrExt as _,
        fs::{MetadataExt as _, PermissionsExt as _},
    },
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    Detailed,
    InventoryGlobal,
    InventoryCallers,
    Counter,
}

/// An object built by the nightly Cargo from `crates/ebpf`, with its native
/// C units linked in.
#[derive(Clone, Copy)]
pub struct RustObject {
    pub flavor: Flavor,
    /// Journal-roots content: the private proof or the production journal.
    pub journal: bool,
    /// The bank core linked into a bank proof, with its defines and exports.
    pub bank: Option<Bank>,
    pub units: &'static [&'static str],
    pub features: &'static [&'static str],
    /// Folder under `OUT_DIR` for the output, or "" for `OUT_DIR` itself.
    pub subdir: &'static str,
    /// Ends the names of this object's native bitcode files.
    pub suffix: &'static str,
    pub target_dir: &'static str,
    pub output: &'static str,
    /// Records the rustflags of this object for the host tests.
    pub flags_var: &'static str,
}

#[derive(Clone, Copy)]
pub struct Bank {
    pub unit: &'static str,
    pub defines: &'static [&'static str],
    pub exports: &'static [&'static str],
}

// Only caller Inventory retains the exact identity core. Neither Inventory
// flavor has a fork wrapper, root affiliation, or START dependency.
const INVENTORY_GLOBAL_UNITS: &[&str] = &["task_owner", "exec_task"];
const INVENTORY_CALLERS_UNITS: &[&str] = &[
    "image_identity",
    "selected_detailed_baseline",
    "task_owner",
    "exec_task",
];
const DETAILED_UNITS: &[&str] = &[
    "image_identity",
    "image_identity_fork",
    "image_identity_query",
    "selected_detailed",
    "task_owner",
    "root_affiliation",
    "instance_epoch",
    "exec_task",
];

pub const DETAILED: RustObject = RustObject {
    flavor: Flavor::Detailed,
    journal: false,
    bank: None,
    units: DETAILED_UNITS,
    features: &[],
    subdir: "",
    suffix: "detailed",
    target_dir: "ebpf-target",
    output: "p11scope-ebpf",
    flags_var: "P11SCOPE_BPF_RUSTFLAGS_DETAILED",
};

/// The three objects every build has.
pub const PRODUCT: [RustObject; 3] = [
    DETAILED,
    RustObject {
        flavor: Flavor::InventoryGlobal,
        units: INVENTORY_GLOBAL_UNITS,
        features: &["inventory-only"],
        suffix: "inventory",
        target_dir: "ebpf-inventory-target",
        output: "p11scope-ebpf-inventory",
        flags_var: "P11SCOPE_BPF_RUSTFLAGS_INVENTORY",
        ..DETAILED
    },
    RustObject {
        flavor: Flavor::InventoryCallers,
        units: INVENTORY_CALLERS_UNITS,
        features: &["inventory-callers"],
        suffix: "inventory-callers",
        target_dir: "ebpf-inventory-callers-target",
        output: "p11scope-ebpf-inventory-callers",
        flags_var: "P11SCOPE_BPF_RUSTFLAGS_INVENTORY_CALLERS",
        ..DETAILED
    },
];

const COUNTER: RustObject = RustObject {
    flavor: Flavor::Counter,
    subdir: "counter-artifacts",
    ..DETAILED
};

/// The private fixed-512 counter controls.
pub const COUNTER_ARTIFACTS: [RustObject; 3] = [
    RustObject {
        features: &["counter-counts"],
        suffix: "counter-counts",
        target_dir: "ebpf-counter-counts-target",
        output: "p11scope-ebpf-counter-counts",
        flags_var: "P11SCOPE_BPF_RUSTFLAGS_COUNTER_COUNTS",
        ..COUNTER
    },
    RustObject {
        features: &["counter-timestamps"],
        suffix: "counter-timestamps",
        target_dir: "ebpf-counter-timestamps-target",
        output: "p11scope-ebpf-counter-timestamps",
        flags_var: "P11SCOPE_BPF_RUSTFLAGS_COUNTER_TIMESTAMPS",
        ..COUNTER
    },
    RustObject {
        features: &["counter-latency"],
        suffix: "counter-latency",
        target_dir: "ebpf-counter-latency-target",
        output: "p11scope-ebpf-counter-latency",
        flags_var: "P11SCOPE_BPF_RUSTFLAGS_COUNTER_LATENCY",
        ..COUNTER
    },
];

// The bank objects share the counts Rust shape so the ordinary maps stay
// identical; only the fixed-512 artifacts take their own flavor.
const BANK: RustObject = RustObject {
    subdir: "counter-bank-growth-v2",
    ..COUNTER
};
const TIMED_EXPORTS: &[&str] = &["p11_bank_enter_timed", "p11_bank_complete_timed"];

pub const COUNTER_BANKS: [RustObject; 3] = [
    RustObject {
        bank: Some(Bank {
            unit: "counter_bank_proof",
            defines: &[],
            exports: &["p11_bank_enter", "p11_bank_complete"],
        }),
        features: &["counter-counts", "counts-bank-proof"],
        suffix: "counts-bank-growth-v2",
        target_dir: "ebpf-counts-bank-growth-v2-target",
        output: "p11scope-ebpf-counts-bank-growth-v2",
        flags_var: "P11SCOPE_BPF_RUSTFLAGS_COUNTER_COUNTS_PROOF",
        ..BANK
    },
    RustObject {
        bank: Some(Bank {
            unit: "counter_bank_timing",
            defines: &[
                "-DP11SCOPE_COUNTER_BANK_PROOF",
                "-DP11SCOPE_BANK_MODE_TIMESTAMPS",
            ],
            exports: TIMED_EXPORTS,
        }),
        features: &["counter-counts", "timestamps-bank-proof"],
        suffix: "timestamps-bank-growth-v2",
        target_dir: "ebpf-timestamps-bank-growth-v2-target",
        output: "p11scope-ebpf-timestamps-bank-growth-v2",
        flags_var: "P11SCOPE_BPF_RUSTFLAGS_COUNTER_TIMESTAMPS_PROOF",
        ..BANK
    },
    RustObject {
        bank: Some(Bank {
            unit: "counter_bank_timing",
            defines: &[
                "-DP11SCOPE_COUNTER_BANK_PROOF",
                "-DP11SCOPE_BANK_MODE_LATENCY",
            ],
            exports: TIMED_EXPORTS,
        }),
        features: &["counter-counts", "latency-bank-proof"],
        suffix: "latency-bank-growth-v2",
        target_dir: "ebpf-latency-bank-growth-v2-target",
        output: "p11scope-ebpf-latency-bank-growth-v2",
        flags_var: "P11SCOPE_BPF_RUSTFLAGS_COUNTER_LATENCY_PROOF",
        ..BANK
    },
];

pub const JOURNAL_PROOF: RustObject = RustObject {
    journal: true,
    subdir: "journal-proof-v1",
    suffix: "journal-proof-v1",
    target_dir: "ebpf-journal-proof-v1-target",
    output: "p11scope-ebpf-journal-proof-v1",
    flags_var: "P11SCOPE_BPF_RUSTFLAGS_JOURNAL_PROOF",
    ..DETAILED
};

pub const JOURNAL: RustObject = RustObject {
    subdir: "journal-v1",
    suffix: "journal-v1",
    target_dir: "ebpf-journal-v1-target",
    output: "p11scope-ebpf-journal-v1",
    flags_var: "P11SCOPE_BPF_RUSTFLAGS_JOURNAL",
    ..JOURNAL_PROOF
};

/// An object clang writes straight to a BPF ELF: no Rust crate, no nightly
/// and no bpf-linker take part, and no capacity or diagnostic variant exists.
struct ClangObject {
    source: &'static str,
    output: &'static str,
    /// Explicit CPU baseline, so it cannot drift with compiler upgrades.
    mcpu: &'static str,
    receipt: &'static str,
    /// Also check that the host `<linux/bpf.h>` agrees with `identity_iter.rs`.
    checks_uapi: bool,
}

const CLANG_OBJECTS: [ClangObject; 3] = [
    // The identity iterator. `-mcpu=v1` is the clang default, verified
    // byte-identical to the flagless build.
    ClangObject {
        source: "vma_identity.c",
        output: "p11scope-ebpf-identity",
        mcpu: "v1",
        receipt: "p11scope-identity-build-info.txt",
        checks_uapi: true,
    },
    // Pre-arm witness: `v3` for fetch-add and compare-exchange.
    ClangObject {
        source: "prearm_witness.c",
        output: "p11scope-ebpf-prearm-witness",
        mcpu: "v3",
        receipt: "p11scope-prearm-witness-build-info.txt",
        checks_uapi: false,
    },
    // Run-tree first-map stop: only an owned, pause-armed `run` loads it.
    ClangObject {
        source: "member_stop.c",
        output: "p11scope-ebpf-member-stop",
        mcpu: "v3",
        receipt: "p11scope-member-stop-build-info.txt",
        checks_uapi: false,
    },
];

/// Build the clang objects, each with its receipt.
///
/// Tool trust, stated plainly: ordinary builds trust their tool environment,
/// the `PATH` `clang-18` plus the system headers. This resolves the first
/// EXECUTABLE `clang-18` on `PATH` to an absolute path ONCE, executes that
/// path for both the compile and the UAPI check, and records it with its
/// realpath, its digest, the full argv, the CPU baseline, the `PATH`
/// directories, the candidate permission bits and the object digest.
/// Every existing `PATH` directory is watched (a new shadowing file bumps its
/// directory), every candidate file is watched (content changes) and `PATH`
/// itself is watched, so a compiler change shows up as a changed record,
/// never as a silent identical build. Chmod-only flips change no mtime cargo
/// sees; the harness catches them by comparing the recorded and live bits.
/// All of this acts at rebuild time: the record binds the compiler that ran,
/// not custody across invocations. Outside it: replacing the compiler during
/// a build, `PATH` directories that do not exist yet (listed, unwatched), and
/// executability changes by ACL or remount, which move no mtime or mode.
pub fn build_clang_objects() {
    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set"));
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR not set"));
    let path_env = env::var_os("PATH").unwrap_or_default();
    let build_cwd = env::current_dir().expect("build cwd");
    // Resolved before compiling: this absolute path is both executed and
    // recorded, so no PATH decoy or relative entry can split the two.
    let compiler = clang_resolve::resolve_executable_in(clang::CLANG, &path_env, &build_cwd)
        .expect("an executable clang-18 on PATH");
    let dirs = clang_resolve::path_dirs_in(&path_env, &build_cwd);
    let candidates = clang_resolve::candidate_files_in(clang::CLANG, &path_env, &build_cwd);
    println!("cargo:rerun-if-changed={}", compiler.display());
    for dir in &dirs {
        if dir.is_dir() {
            println!("cargo:rerun-if-changed={}", dir.display());
        }
    }
    for candidate in &candidates {
        if *candidate != compiler {
            println!("cargo:rerun-if-changed={}", candidate.display());
        }
    }
    let realpath = compiler.canonicalize().unwrap_or_else(|_| compiler.clone());
    let target = match env::var("CARGO_CFG_TARGET_ENDIAN").as_deref() {
        Ok("big") => "bpfeb",
        _ => "bpfel",
    };
    // Fixed source prefix, fixed compilation directory and no recorded command
    // line, so an object never records the build host's checkout path.
    let mut file_prefix_map = OsString::from("-ffile-prefix-map=");
    file_prefix_map.push(manifest_dir.as_os_str());
    file_prefix_map.push("=/p11scope");
    let native = manifest_dir.join("crates/ebpf/native");

    for object in &CLANG_OBJECTS {
        let mcpu = format!("-mcpu={}", object.mcpu);
        let cflags = [
            "-target",
            target,
            &mcpu,
            "-O2",
            "-g",
            "-gno-record-gcc-switches",
            "-fdebug-compilation-dir=/p11scope/native",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-c",
        ];
        // Built once, for both execution and the receipt.
        let mut compile: Vec<OsString> = cflags.iter().map(OsString::from).collect();
        compile.push(file_prefix_map.clone());
        compile.push(native.join(object.source).into_os_string());
        compile.push("-o".into());
        compile.push(object.output.into());
        clang::run(&compiler, &out_dir, &compile, object.output);

        let mut info = format!(
            "compiler_path={}\ncompiler_realpath={}\ncompiler_sha256={}\ntarget={target}\nmcpu={}\ncflags={}\ncompile_cwd={}\n",
            compiler.display(),
            realpath.display(),
            sha256_hex(&compiler),
            object.mcpu,
            cflags.join(" "),
            out_dir.display(),
        );
        record_argv(&mut info, "compile", &compiler, &compile);
        if object.checks_uapi {
            // Syntax only: the `_Static_assert`s are the product, so a layout
            // mismatch fails here instead of mis-issuing syscalls at runtime.
            let mut uapi: Vec<OsString> = ["-fsyntax-only", "-Wall", "-Wextra", "-Werror"]
                .map(OsString::from)
                .to_vec();
            uapi.push(native.join("uapi_check.c").into_os_string());
            clang::run(&compiler, &build_cwd, &uapi, "the UAPI header check");
            record_argv(&mut info, "uapi", &compiler, &uapi);
        }
        info.push_str(&format!(
            "path_env={}\nbuild_cwd={}\npath_dir_count={}\n",
            path_env.to_string_lossy(),
            build_cwd.display(),
            dirs.len(),
        ));
        for (index, dir) in dirs.iter().enumerate() {
            info.push_str(&format!("path_dir{index}={}\n", dir.display()));
        }
        info.push_str(&format!("candidate_count={}\n", candidates.len()));
        for (index, candidate) in candidates.iter().enumerate() {
            let mode = candidate
                .metadata()
                .expect("candidate metadata")
                .permissions()
                .mode()
                & 0o7777;
            info.push_str(&format!(
                "candidate{index}_path={}\ncandidate{index}_mode={mode:04o}\n",
                candidate.display(),
            ));
        }
        info.push_str(&format!(
            "object_sha256={}\n",
            sha256_hex(&out_dir.join(object.output))
        ));
        std::fs::write(out_dir.join(object.receipt), info).expect("writing clang build info");
    }
}

/// Lossy words for the receipt (the pins compare lossy too).
fn record_argv(info: &mut String, name: &str, compiler: &Path, args: &[OsString]) {
    info.push_str(&format!("{name}_argc={}\n", args.len() + 1));
    let argv = std::iter::once(compiler.as_os_str()).chain(args.iter().map(OsString::as_os_str));
    for (index, arg) in argv.enumerate() {
        info.push_str(&format!("{name}_arg{index}={}\n", arg.to_string_lossy()));
    }
}

/// Hex sha256 of a file's bytes.
pub fn sha256_hex(path: &Path) -> String {
    let bytes = std::fs::read(path).expect("reading file for digest");
    Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// What tells one bpf-linker from another, for the path of the files it links:
/// cargo does not notice a new linker, so without this a copied target folder
/// would keep objects the old one made. Every `bpf-linker` on PATH counts
/// (the first may be a shim), and a change of one reruns the build script.
pub fn linker_identity(cwd: &Path) -> String {
    let path_env = std::env::var_os("PATH").unwrap_or_default();
    let version = Command::new("bpf-linker")
        .arg("--version")
        .output()
        .expect("run bpf-linker --version");
    assert!(version.status.success(), "bpf-linker --version failed");
    let mut identity = String::from_utf8_lossy(&version.stdout).into_owned();
    for candidate in clang_resolve::candidate_files_in("bpf-linker", &path_env, cwd) {
        println!("cargo:rerun-if-changed={}", candidate.display());
        let metadata = candidate.metadata().expect("bpf-linker metadata");
        identity.push_str(&format!(
            "{}\n{} {}.{}\n",
            candidate.display(),
            metadata.len(),
            metadata.mtime(),
            metadata.mtime_nsec(),
        ));
    }
    identity
}

/// An object must read the same from every checkout, so one that names this
/// checkout or its build folder is refused instead of shipped.
pub fn refuse_checkout_paths(object: &Path, folders: &[&Path]) -> Result<(), String> {
    let bytes =
        std::fs::read(object).map_err(|error| format!("reading {}: {error}", object.display()))?;
    for folder in folders {
        let name = folder.as_os_str().as_bytes();
        if !name.is_empty() && bytes.windows(name.len()).any(|window| window == name) {
            return Err(format!(
                "{} names the build folder {}: a kernel object must not depend on where it was built",
                object.display(),
                folder.display()
            ));
        }
    }
    Ok(())
}
