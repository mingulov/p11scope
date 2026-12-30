//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Builds the BPF object with the nightly toolchain and hands cargo the
//! path via OUT_DIR, so `p11scope` ships one self-contained binary.
//!
//! `aya_build::build_ebpf` was tried first (per the brief) and shells out to
//! `cargo build --package <name> --bins ...` with no `--manifest-path` and
//! no `current_dir` override — it only resolves `<name>` when the eBPF
//! crate is a real member of *this* workspace. `crates/ebpf` deliberately
//! is not (Task 3): it pins its own `[workspace]` table so the bpf-target,
//! `#![no_std]` bin never gets pulled into a host-target build. Making it a
//! real member (even via `default-members` exclusion, as the upstream
//! aya-template does) breaks `cargo test --workspace`, which ignores
//! `default-members` and tries to compile the bin for the host, failing
//! with "duplicate lang item `panic_impl`" (verified locally). Declaring it
//! as a `[build-dependencies]` path dep instead trips a cargo resolver
//! panic ("did not find features for ... within activated_features") on
//! this toolchain, since it's a bin-only crate pulled in as a build-dep.
//! So: fallback per the brief — shell out to the same nightly command
//! Task 3 used and copy the artifact into OUT_DIR ourselves.
//!
use std::{
    env,
    ffi::OsString,
    path::{Path, PathBuf},
};

#[path = "build_support/bpf_stage.rs"]
mod bpf_stage;
#[path = "build_support/bpf_tools.rs"]
mod bpf_tools;
#[path = "build_support/bpf_watches.rs"]
mod bpf_watches;
#[path = "build_support/clang.rs"]
mod clang;
#[path = "build_support/clang_resolve.rs"]
mod clang_resolve;
#[path = "build_support/kernel_objects.rs"]
mod kernel_objects;
#[path = "build_support/semantic_rustc.rs"]
mod semantic_rustc;
#[path = "build_support/switches.rs"]
mod switches;

use kernel_objects::{Flavor, RustObject};

/// What the switches and features ask of the objects of one build.
#[derive(Clone, Copy)]
struct Config {
    small_ring: bool,
    small_state_maps: bool,
    small_discovery_ring: bool,
    wide_detailed: bool,
    stub_object_attributes: bool,
    unsafe_unvalidated: bool,
    birth_marker: bool,
    loader_gate: bool,
}

/// Drops host-only coverage instrumentation from rustflags before they are
/// forwarded to the freestanding BPF target: `-C instrument-coverage`
/// pairs, `--cfg=coverage`, and `--cfg coverage` pairs. Everything else
/// passes through untouched, reseparated with `sep`.
fn strip_coverage_flags_separated(encoded: &str, sep: char) -> String {
    let tokens: Vec<&str> = encoded
        .split(sep)
        .filter(|token| !token.is_empty())
        .collect();
    let mut kept = Vec::with_capacity(tokens.len());
    let mut index = 0;
    while index < tokens.len() {
        let token = tokens[index];
        if token == "-C"
            && tokens.get(index + 1).is_some_and(|next| {
                next == &"instrument-coverage" || next == &"instrument_coverage"
            })
        {
            index += 2;
            continue;
        }
        if token == "--cfg=coverage" || token == "--cfg=coverage-nightly" {
            index += 1;
            continue;
        }
        if token == "--cfg"
            && tokens
                .get(index + 1)
                .is_some_and(|next| next == &"coverage" || next == &"coverage-nightly")
        {
            index += 2;
            continue;
        }
        kept.push(token);
        index += 1;
    }
    kept.join(&sep.to_string())
}

/// [`strip_coverage_flags_separated`] for `\u{1f}`-encoded rustflags.
fn strip_coverage_flags(encoded: &str) -> String {
    strip_coverage_flags_separated(encoded, '\u{1f}')
}

fn emit_env(name: &str, value: impl std::fmt::Display) {
    println!("cargo:rustc-env={name}={value}");
}

fn emit_cfg(name: &str, on: bool) {
    println!("cargo:rustc-check-cfg=cfg({name})");
    if on {
        println!("cargo:rustc-cfg={name}");
    }
}

/// Consumers go by this emitted set, never by which files exist: switching a
/// set off cannot expose stale objects, and no cache has to be deleted.
fn emit_selection(name: &str, on: bool, outputs: &str) {
    emit_env(&format!("{name}_ENABLED"), u8::from(on));
    emit_env(&format!("{name}_OUTPUTS"), if on { outputs } else { "" });
}

fn main() {
    // Refuse malformed requests before any compiler or native build work.
    let counter_artifacts = switches::switch("P11SCOPE_COUNTER_ARTIFACTS") == Some(true);
    // FULL and wide release builds embed the three bank objects (fixed bank
    // geometry, independent of the Detailed slot profile) unless switched off.
    let counter_objects_request = switches::switch("P11SCOPE_COUNTER_OBJECTS");
    // The private journal-roots proof: the production journal's BPF content
    // under its own name.
    let journal_proof = switches::switch("P11SCOPE_JOURNAL_PROOF") == Some(true);
    // Unset selects the production journal exactly when the build can carry it
    // (FULL or wide capacities, no SMALL, unsafe, private proof or counter
    // artifacts); P0 carries it with attribute capture stubbed.
    let journal_request = switches::switch("P11SCOPE_JOURNAL");
    // Unset follows the journal (a marker with no journal object can never
    // arm, so it would add hook code and a map for nothing).
    let birth_marker_request = switches::switch("P11SCOPE_BIRTH_MARKER");
    // Staged loader-gate activation: off compiles the gate out of every object.
    // On, it goes into the Detailed flavors, and only the loader hit path
    // waits for the runtime cutover latch; the bank-aware allocator refuses
    // until the bank select is published, which nothing does yet, so publish
    // it before loading a gated build.
    let loader_gate = switches::switch("P11SCOPE_LOADER_GATE") == Some(true);
    // Capacity reads come before any emission: the journal and marker
    // selections depend on them. SMALL_RING forces a tiny ring so that a high
    // call rate overflows it (the induced-gap test).
    let config = {
        let small_ring = switches::small_switch("P11SCOPE_SMALL_RING");
        let small_state_maps = switches::small_switch("P11SCOPE_SMALL_STATE_MAPS");
        let small_discovery_ring = switches::small_switch("P11SCOPE_SMALL_DISCOVERY_RING");
        Config {
            small_ring,
            small_state_maps,
            small_discovery_ring,
            wide_detailed: env::var_os("CARGO_FEATURE_WIDE_DETAILED_2112").is_some(),
            stub_object_attributes: env::var_os("CARGO_FEATURE_STUB_OBJECT_ATTRIBUTES").is_some(),
            unsafe_unvalidated: env::var_os("CARGO_FEATURE_UNSAFE_UNVALIDATED_METADATA").is_some(),
            birth_marker: false,
            loader_gate,
        }
    };
    let small_build = config.small_ring || config.small_state_maps || config.small_discovery_ring;
    let not_full = small_build
        || config.wide_detailed
        || config.stub_object_attributes
        || config.unsafe_unvalidated;
    // Explicit =1 refuses; unset omits silently where the build cannot carry it.
    assert!(
        journal_request != Some(true) || !(small_build || config.unsafe_unvalidated),
        "production journal requires FULL or wide release capacities without SMALL or unsafe"
    );
    assert!(
        !(journal_request == Some(true) && counter_artifacts),
        "production journal requires a separate configuration from counter artifacts"
    );
    let production_journal = journal_request.unwrap_or(
        !(small_build || config.unsafe_unvalidated || journal_proof || counter_artifacts),
    );
    let config = Config {
        birth_marker: birth_marker_request.unwrap_or(production_journal),
        ..config
    };
    emit_cfg("p11scope_journal_roots", journal_proof);
    emit_cfg("p11scope_journal", production_journal);
    emit_cfg("p11scope_birth_marker", config.birth_marker);
    emit_env(
        "P11SCOPE_BIRTH_MARKER_ENABLED",
        u8::from(config.birth_marker),
    );
    // Emitted before any compiler work, so the preflight harness observes them
    // at its tripwire.
    emit_env("P11SCOPE_JOURNAL_ENABLED", u8::from(production_journal));
    emit_env(
        "P11SCOPE_JOURNAL_OUTPUTS",
        if production_journal { "journal-v1" } else { "" },
    );
    // File watches, never directory watches: the seed restamps directories,
    // which would rerun this script (and rebuild the crate) in every new
    // worktree. See build_support/bpf_watches.rs.
    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set"));
    for input in bpf_watches::rerun_if_changed(&manifest_dir)
        .unwrap_or_else(|error| panic!("BPF watch list: {error}"))
    {
        println!("cargo:rerun-if-changed={input}");
    }
    // The identity build resolves clang-18 via PATH and records the hit.
    // The names stay here, next to the reads: a test pins that co-location.
    for name in [
        "P11SCOPE_BPF_STAGE_ROOT",
        "P11SCOPE_PREPARED_BPF_CARGO",
        "P11SCOPE_PREPARED_BPF_RUSTC",
        "CARGO_HOME",
        "HOME",
        "PATH",
        "LD_LIBRARY_PATH",
    ] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_UNSAFE_UNVALIDATED_METADATA");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_WIDE_DETAILED_2112");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_STUB_OBJECT_ATTRIBUTES");
    // The Inventory validator pins the DISCOVERY size this build compiled
    // (8 MiB, or 4 KiB here), so the small-ring build loads again.
    emit_cfg("p11scope_small_discovery_ring", config.small_discovery_ring);
    assert!(
        !counter_artifacts || !not_full,
        "private counter artifacts currently require default FULL capacities without SMALL, WIDE, unsafe or P0"
    );
    assert!(
        !journal_proof || !not_full,
        "private journal proof requires default FULL capacities without SMALL, WIDE, unsafe or P0"
    );
    assert!(
        !(journal_proof && counter_artifacts),
        "private journal proof requires a separate configuration from counter artifacts"
    );
    // SMALL omits the bank objects silently only when unset. P0 and unsafe
    // builds embed identical bank bytes (counter flavors take neither).
    assert!(
        counter_objects_request != Some(true) || !small_build,
        "P11SCOPE_COUNTER_OBJECTS=1 with SMALL refuses: unset omits silently"
    );
    let counter_objects = counter_objects_request != Some(false) && !small_build;
    // Private discovery for the real early-refusal driver: the selection used
    // below, recorded before any compiler is called.
    emit_env(
        "P11SCOPE_JOURNAL_PROOF_COUNTER_OBJECTS",
        u8::from(counter_objects),
    );
    emit_env(
        "P11SCOPE_JOURNAL_PROOF_BUILD_SCRIPT",
        env::current_exe()
            .expect("build script executable")
            .display(),
    );
    semantic_rustc::emit_proof();

    for object in &kernel_objects::PRODUCT {
        build_object(object, config);
    }
    kernel_objects::build_clang_objects();
    // Counter objects take no capacity or diagnostic variant of the build.
    let fixed = Config {
        small_ring: false,
        small_state_maps: false,
        small_discovery_ring: false,
        wide_detailed: false,
        stub_object_attributes: false,
        ..config
    };
    if counter_artifacts {
        for object in &kernel_objects::COUNTER_ARTIFACTS {
            build_object(object, fixed);
        }
    }
    emit_cfg("p11scope_counter_objects", counter_objects);
    if counter_objects {
        for object in &kernel_objects::COUNTER_BANKS {
            build_object(object, fixed);
        }
    }
    if journal_proof {
        build_object(&kernel_objects::JOURNAL_PROOF, fixed);
    }
    if production_journal {
        // The journal object takes the build's own Detailed geometry: wide
        // builds carry the wide journal (STATS 2112, RV 8192, native slot
        // bounds 2112), matching the host's Detailed planning, and P0 stubs
        // attribute capture like its Detailed object. A 512 journal under a
        // wide host would shed slots silently at the shared entry bound.
        build_object(
            &kernel_objects::JOURNAL,
            Config {
                wide_detailed: config.wide_detailed,
                stub_object_attributes: config.stub_object_attributes,
                ..fixed
            },
        );
    }
    emit_env("P11SCOPE_LOADER_GATE_ENABLED", u8::from(loader_gate));
    emit_selection("P11SCOPE_JOURNAL_PROOF", journal_proof, "journal-proof-v1");
    emit_selection(
        "P11SCOPE_COUNTER_OBJECTS",
        counter_objects,
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2",
    );
    emit_selection(
        "P11SCOPE_COUNTER_ARTIFACTS",
        counter_artifacts,
        "counts,timestamps,latency",
    );
    let small = if config.small_discovery_ring {
        "-small-discovery"
    } else {
        ""
    };
    emit_env("P11SCOPE_INVENTORY_VARIANT", format!("inventory{small}"));
    emit_env(
        "P11SCOPE_INVENTORY_CALLERS_VARIANT",
        format!("inventory-callers{small}"),
    );
}

/// Append one flag to `\u{1f}`-encoded rustflags.
fn push_flag(flags: &mut String, flag: &str) {
    if !flags.is_empty() {
        flags.push('\u{1f}');
    }
    flags.push_str(flag);
}

fn export(flags: &mut String, symbols: &[&str]) {
    for symbol in symbols {
        push_flag(flags, "-C");
        push_flag(flags, &format!("link-arg=--export={symbol}"));
    }
}

fn build_object(object: &RustObject, config: Config) {
    // The gate wires the loader producer, which only Detailed flavors run.
    // Inventory and counter objects stay byte-identical either way.
    let loader_gate = config.loader_gate && object.flavor == Flavor::Detailed;
    let inventory = matches!(
        object.flavor,
        Flavor::InventoryGlobal | Flavor::InventoryCallers
    );
    let counter = object.flavor == Flavor::Counter;
    // Birth marker: the plain Detailed object links the admission control row
    // (the journal content always does); counter and inventory keep no marker
    // state. One gate for the unit, define and exports.
    let journal_marker =
        config.birth_marker && object.flavor == Flavor::Detailed && !object.journal;
    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set"));
    // Build the BPF crates from a content-addressed stage at a fixed absolute
    // path, never from the checkout: cargo feeds an outside-the-directory path
    // dependency's location into `-C metadata` and an LLVM layout decision, so
    // identical sources at different checkout paths build byte-different
    // objects (build_support/bpf_stage explains the channel). The stage keeps
    // `ebpf/` and `ebpf-common/` side by side so `../ebpf-common` resolves.
    let stage_lease = bpf_stage::stage_bpf_sources(&manifest_dir)
        .unwrap_or_else(|error| panic!("staging BPF sources: {error}"));
    let bpf_stage = stage_lease.path();
    let mut out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR not set"));
    if !object.subdir.is_empty() {
        out_dir.push(object.subdir);
        std::fs::create_dir_all(&out_dir).expect("creating the object's output folder");
    }

    let target = match env::var("CARGO_CFG_TARGET_ENDIAN").as_deref() {
        Ok("big") => "bpfeb-unknown-none",
        _ => "bpfel-unknown-none",
    };
    let mut cmd = bpf_tools::bpf_cargo_command_from_env()
        .unwrap_or_else(|error| panic!("selecting BPF Cargo and rustc: {error}"));

    let mut units = object.units.to_vec();
    if let Some(bank) = object.bank {
        units.push(bank.unit);
    }
    if journal_marker {
        units.push("journal_marker");
    }
    if object.journal {
        units.extend(["object_journal", "journal_marker"]);
    }
    if loader_gate {
        units.push("loader_gate");
    }
    let mut native_bitcodes = Vec::new();
    let linker = kernel_objects::linker_identity(&manifest_dir);
    for unit in units {
        let suffix = object.suffix;
        let bitcode = out_dir.join(format!("{unit}-{suffix}.bc"));
        // The embedded object keeps DWARF/BTF line info. Name the native
        // sources by a fixed prefix, as the compilation directory already is,
        // and record no compile command line (some distribution clangs do by
        // default), so the object never records the build host's checkout
        // path. The sources compile from the BPF stage, whose fixed path is
        // itself checkout-independent; the prefix map keeps it out of DWARF.
        let mut file_prefix_map = OsString::from("-ffile-prefix-map=");
        file_prefix_map.push(bpf_stage.as_os_str());
        file_prefix_map.push("=/p11scope");
        let mut args: Vec<OsString> = [
            "-target",
            if target.starts_with("bpfeb") {
                "bpfeb"
            } else {
                "bpfel"
            },
            "-O2",
            "-g",
            "-gno-record-gcc-switches",
            "-fdebug-compilation-dir=/p11scope/native",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-emit-llvm",
            "-c",
        ]
        .map(OsString::from)
        .to_vec();
        args.push(file_prefix_map);
        args.push(
            bpf_stage
                .join(format!("ebpf/native/{unit}.c"))
                .into_os_string(),
        );
        args.push("-o".into());
        args.push(bitcode.file_name().expect("native bitcode basename").into());
        let mut define = |name: &str| args.push(name.into());
        if inventory {
            define("-DP11SCOPE_INVENTORY_ONLY");
        } else if config.small_state_maps
            && !matches!(unit, "image_identity" | "image_identity_fork")
        {
            define("-DP11SCOPE_SMALL_STATE_MAPS");
        }
        // The journal roots read the same owner bound through
        // object_journal.c, so the wide journal object widens that unit with
        // task_owner; every other unit keeps its bound.
        let wide = !inventory && config.wide_detailed;
        if wide && matches!(unit, "task_owner" | "object_journal") {
            define("-DP11SCOPE_OWNER_SLOT_BOUND=2112U");
        }
        if counter && unit == "task_owner" {
            if object.bank.is_some() {
                define("-DP11SCOPE_COUNTER_BANK_PROOF");
                define("-DP11SCOPE_OWNER_SLOT_BOUND=8192U");
            } else {
                define("-DP11SCOPE_OWNER_SLOT_BOUND=512U");
            }
        }
        if wide && unit == "instance_epoch" {
            define("-DP11SCOPE_INSTANCE_SLOT_BOUND=2112U");
        }
        if object.bank.is_some() && unit == "instance_epoch" {
            define("-DP11SCOPE_INSTANCE_SLOT_BOUND=8192U");
        }
        // The exec-birth and scope-gap globals go into the Detailed instance
        // witness; the journal witness carries the same READY writer beside its
        // gap, so opted-in sessions can birth on exec.
        if journal_marker && unit == "instance_epoch" {
            define("-DP11SCOPE_JOURNAL_MARKER");
        }
        if object.journal {
            if matches!(unit, "task_owner" | "object_journal") {
                define("-DP11SCOPE_OBJECT_JOURNAL");
            }
            if unit == "instance_epoch" {
                define("-DP11SCOPE_JOURNAL_GAP");
                define("-DP11SCOPE_JOURNAL_MARKER");
            }
        }
        // Flavor-wide, like INVENTORY_ONLY: every unit in a gated build sees
        // the same selection, so guarded maps and their externs cannot differ.
        if loader_gate {
            define("-DP11SCOPE_LOADER_GATE");
        }
        if let Some(bank) = object.bank
            && unit == bank.unit
        {
            bank.defines.iter().for_each(|name| define(name));
        }
        clang::run(
            Path::new(clang::CLANG),
            &out_dir,
            &args,
            &format!("native {unit} ({suffix})"),
        );
        // Cargo does not fingerprint the contents of a native link-arg file.
        // A content-addressed path changes rustc's link flags, so any C change
        // rebuilds the BPF ELF. The path is not under OUT_DIR, which differs
        // per checkout; the copy there stays for whoever reads the build.
        let digest = kernel_objects::sha256_hex(&bitcode);
        let name = format!("{unit}-{suffix}-{digest}.bc");
        let kept = out_dir.join(&name);
        std::fs::rename(&bitcode, &kept).expect("naming native bitcode by content");
        let bytes = std::fs::read(&kept).expect("reading native bitcode");
        let linked = bpf_stage::publish_linked_input(&stage_lease, &name, &bytes, &linker)
            .unwrap_or_else(|error| panic!("keeping native bitcode for the linker: {error}"));
        native_bitcodes.push(linked);
    }

    let target_dir = out_dir.join(object.target_dir);
    cmd.args([
        "build",
        "--locked",
        "--release",
        "--target",
        target,
        "-Z",
        "build-std=core",
        "--manifest-path",
    ])
    .arg(bpf_stage.join("ebpf/Cargo.toml"));
    bpf_tools::isolate_bpf_output(&mut cmd, &target_dir);
    let mut features = object.features.to_vec();
    if object.flavor == Flavor::Detailed && config.wide_detailed {
        features.push("wide-detailed-2112");
    }
    // P0-only ship vehicle: the Detailed object alone carries attribute
    // adapters; the inventory flavors take the feature only to omit the
    // keymeta info pair (exact 12-program list, spec §17.4). Counter flavors
    // never take it, so bank bytes stay identical.
    if config.stub_object_attributes && !counter {
        features.push("stub-object-attributes");
    }
    if config.small_ring && !inventory {
        features.push("small-ring");
    }
    if config.small_state_maps && !inventory {
        features.push("small-state-maps");
    }
    if config.small_discovery_ring {
        features.push("small-discovery-ring");
    }
    // Coverage instrumentation is host-only: the freestanding BPF target has
    // no profiler runtime (SYSPLAN residual F-40). A no-op for ordinary builds.
    let mut flags = strip_coverage_flags(&env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default());
    for (cfg, on) in [
        ("p11scope_journal_roots", object.journal),
        ("p11scope_birth_marker", journal_marker),
        ("p11scope_loader_gate", loader_gate),
    ] {
        push_flag(&mut flags, &format!("--check-cfg=cfg({cfg})"));
        if on {
            push_flag(&mut flags, &format!("--cfg={cfg}"));
        }
    }
    // Host-absolute paths must not leak into the BPF objects: remap the staged
    // sources, the checkout, the cargo home (registry sources) and the inner
    // toolchain sysroot out of embedded paths.
    for (from, to) in bpf_stage::remap_prefixes(bpf_stage)
        .unwrap_or_else(|error| panic!("BPF remap prefixes: {error}"))
    {
        push_flag(&mut flags, "--remap-path-prefix");
        push_flag(&mut flags, &format!("{from}={to}"));
    }
    // Native task storage and typed tracepoint require BTF/CO-RE in every build.
    for flag in [
        "-C",
        "linker=bpf-linker",
        "-C",
        "debuginfo=2",
        "-C",
        "link-arg=--btf",
    ] {
        push_flag(&mut flags, flag);
    }
    export(
        &mut flags,
        &["p11_owner_refund", "p11_owner_lease", "p11_read_ia32_arg"],
    );
    if object.flavor != Flavor::InventoryGlobal {
        export(&mut flags, &["p11_link_current_identity"]);
    }
    // The EXEC ticket helper is exported only where the stamp can run:
    // counter flavors compile the stamp out and must not retain it.
    if matches!(object.flavor, Flavor::Detailed | Flavor::InventoryCallers) {
        export(&mut flags, &["p11_link_current_cookie"]);
    }
    if let Some(bank) = object.bank {
        export(&mut flags, bank.exports);
    }
    if object.journal {
        export(
            &mut flags,
            &[
                "p11_journal_begin",
                "p11_journal_returning",
                "p11_journal_settle_prepare",
                "p11_journal_settle_finish",
                "p11_owner_start_remove_reason",
                "p11_instance_exec_birth",
                "p11_instance_scope_gap",
                "JOURNAL_START",
                "JOURNAL_CTL",
                "JOURNAL_MARKER_CTL",
                "EVENTS",
                "DESCRIPTORS",
                "INSTANCE_START",
                "EVIDENCE",
            ],
        );
    }
    if object.flavor == Flavor::InventoryCallers {
        export(&mut flags, &["p11_inventory_image_baseline"]);
    }
    // The exec-time exe identity is exported in every flavor like the
    // predicate beside it (behaviour is runtime-gated).
    export(
        &mut flags,
        &[
            "p11_exec_dumpability",
            "p11_exec_kernel_thread",
            "p11_exe_identity",
        ],
    );
    if !inventory {
        export(
            &mut flags,
            &[
                "p11_link_fork_allowed",
                "p11_link_emit_fork",
                "task_newtask",
                // The continuity witness (native instance_epoch.c).
                "p11_inst_vma_map",
                "p11_inst_vma_unmap",
                "p11_inst_vma_copy",
                "p11_inst_vma_retcopy",
                "p11_image_exec_release",
                "p11_image_mmap_release",
                "p11_image_query",
                "p11_selected_bootstrap",
                "p11_selected_cgroup_migrate",
                "p11_selected_current_allowed",
                "p11_instance_entry",
                "p11_instance_return",
                "p11_instance_exec",
                // Rust globals defined in the BPF crate root.
                "p11_stable_cell",
                "p11_alias_scan",
                "p11_alias_capacity",
                "START",
            ],
        );
        if loader_gate {
            push_flag(&mut flags, "-Clink-arg=--export=LOADER_GATE");
            push_flag(&mut flags, "-Clink-arg=--export=LOADER_GATE_CTL");
            push_flag(&mut flags, "-Clink-arg=--export=LOADER_GATE_ACK");
        }
        // The last three: subordinate custody the native owner resolves.
        export(
            &mut flags,
            &[
                "STOP_GATE",
                "OBJECT_START",
                "OBJECT_DESCRIPTORS",
                "OBJECT_ZERO",
            ],
        );
    }
    // The journal list above already carries both marker globals.
    if journal_marker {
        export(
            &mut flags,
            &["p11_instance_exec_birth", "p11_instance_scope_gap"],
        );
    }
    for bitcode in &native_bitcodes {
        push_flag(&mut flags, "-C");
        push_flag(
            &mut flags,
            &format!("link-arg={}", bitcode.path().display()),
        );
    }
    export(&mut flags, &["DISCOVERY_STATE"]);
    // Counter objects are identical across FULL, P0 and unsafe builds.
    if !inventory && !counter && config.unsafe_unvalidated {
        features.push("unsafe-unvalidated-metadata");
        // Preserve separately verified diagnostic helpers and BTF signatures.
        export(
            &mut flags,
            &[
                "p11_decode_params",
                "p11_walk_template",
                "p11_walk_template_types",
            ],
        );
    }
    // The crate release profile optimizes for size, which the Detailed object
    // needs for its FULL-capture verifier budget; the same shape doubles the
    // inventory `interface_list_worker` states past the 1M 5.15/6.1 limit, so
    // both inventory flavors restore level 3. This stays the last flag: rustc
    // takes the last `-C opt-level`, so a later one would silently win.
    if inventory {
        push_flag(&mut flags, "-C");
        push_flag(&mut flags, "opt-level=3");
    }
    // Recorded for the host contract test of the effective per-object flags.
    emit_env(object.flags_var, &flags);
    cmd.env("CARGO_ENCODED_RUSTFLAGS", flags);
    // Coverage instrumentation arrives on three channels: plain RUSTFLAGS, the
    // encoded var above, and (for cargo-llvm-cov) a RUSTC_WRAPPER that injects
    // flags per rustc invocation. Strip all three (F-40).
    if let Ok(rustflags) = env::var("RUSTFLAGS") {
        cmd.env("RUSTFLAGS", strip_coverage_flags_separated(&rustflags, ' '));
    }
    cmd.env_remove("RUSTC_WRAPPER");
    for key in [
        "CARGO_LLVM_COV",
        "CARGO_LLVM_COV_SHOW_ENV",
        "CARGO_LLVM_COV_TARGET_DIR",
        "CARGO_LLVM_COV_BUILD_DIR",
        "__CARGO_LLVM_COV_RUSTC_WRAPPER",
        "__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS",
        "__CARGO_LLVM_COV_RUSTC_WRAPPER_CRATE_NAMES",
    ] {
        cmd.env_remove(key);
    }
    if !features.is_empty() {
        cmd.arg("--features").arg(features.join(","));
    }
    let status = cmd
        .status()
        .expect("failed to spawn selected Cargo for crates/ebpf");
    assert!(status.success(), "building crates/ebpf failed: {status}");
    drop(native_bitcodes);
    drop(stage_lease);

    let built = target_dir.join(target).join("release/p11scope-ebpf");
    kernel_objects::refuse_checkout_paths(&built, &[&manifest_dir, &out_dir])
        .unwrap_or_else(|error| panic!("{error}"));
    std::fs::copy(&built, out_dir.join(object.output))
        .unwrap_or_else(|e| panic!("copying {} to OUT_DIR: {e}", built.display()));
}
