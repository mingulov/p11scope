//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The report names a library whose calls may be missing.

use super::*;
use crate::discovery::engine::session_fixture::ScriptedSession;
use std::collections::BTreeSet;
use std::process::Command;

/// A shared library exporting exactly `names`.
fn library(dir: &std::path::Path, file: &str, names: &[&str]) -> PathBuf {
    let source = dir.join(format!("{file}.c"));
    let body: String = names
        .iter()
        .enumerate()
        .map(|(index, name)| format!("long {name}(void *p) {{ (void)p; return {index}; }}\n"))
        .collect();
    std::fs::write(&source, body).expect("write the fixture source");
    let so = dir.join(file);
    let built = Command::new("cc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&source)
        .status()
        .expect("run cc");
    assert!(built.success(), "cc failed for {file}");
    so
}

/// A shared library with a static 2.40 table and the getter that hands
/// it out. Only the first table function is exported; the other two are
/// hidden, so only the table itself hooks them.
fn tabled_library(dir: &std::path::Path) -> PathBuf {
    let source = dir.join("tabled.c");
    std::fs::write(
        &source,
        "long C_Initialize(void *p) { (void)p; return 1; }\n\
         __attribute__((visibility(\"hidden\"))) long I_Finalize(void *p)\n\
             { (void)p; return 2; }\n\
         __attribute__((visibility(\"hidden\"))) long I_GetInfo(void *p)\n\
             { (void)p; return 3; }\n\
         struct version { unsigned char major, minor; };\n\
         struct table { struct version version; void *entry[68]; };\n\
         static struct table T = { {2, 40},\n\
             { (void*)C_Initialize, (void*)I_Finalize, (void*)I_GetInfo } };\n\
         long C_GetFunctionList(void *p) { *(void**)p = (void*)&T; return 0; }\n\
         long NSC_GetFunctionList(void *p) { return C_GetFunctionList(p); }\n",
    )
    .expect("write the fixture source");
    let so = dir.join("tabled.so");
    let built = Command::new("cc")
        .args(["-shared", "-fPIC", "-fno-ipa-icf", "-o"])
        .arg(&so)
        .arg(&source)
        .status()
        .expect("run cc");
    assert!(built.success(), "cc failed for tabled");
    so
}

/// A listed file's own function table is hooked before the first call, not
/// only what the file exports.
#[test]
fn a_listed_library_has_its_table_hooked_before_the_first_call() {
    let dir = tempfile::tempdir().unwrap();
    let tabled = tabled_library(dir.path());
    let engine = module_only_capture(std::slice::from_ref(&tabled));
    // The search found the static table in the file itself.
    let read: Vec<u64> = engine
        .learn
        .run_modules()
        .iter()
        .filter(|module| module.is_read_from_file())
        .flat_map(|module| module.tables.iter())
        .flat_map(|table| table.entries.iter())
        .map(|entry| entry.file_offset)
        .collect();
    assert_eq!(read.len(), 3, "the table in the file");
    // ...and the plan hooks every entry before the first call.
    let hooked: BTreeSet<u64> = engine
        .publish
        .plan()
        .slots
        .iter()
        .map(|slot| slot.file_offset)
        .collect();
    for offset in &read {
        assert!(hooked.contains(offset), "hooked: {hooked:?}");
    }
}

/// An exported NSS spelling is hooked under its own name, like the
/// standard one.
#[test]
fn a_listed_library_has_its_nss_spelling_hooked() {
    let dir = tempfile::tempdir().unwrap();
    let tabled = tabled_library(dir.path());
    let engine = module_only_capture(std::slice::from_ref(&tabled));
    let names: BTreeSet<&str> = engine
        .publish
        .plan()
        .slots
        .iter()
        .flat_map(|slot| slot.names.iter().map(String::as_str))
        .collect();
    assert!(names.contains("NSC_GetFunctionList"), "hooked: {names:?}");
}

/// The listed files stay remembered for the passes that ask again, with
/// the gaps of the ones that could not be hooked (R19).
#[test]
fn a_listed_file_that_is_missing_stays_listed_with_its_gap() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.so");
    let engine = module_only_capture(std::slice::from_ref(&missing));
    assert_eq!(
        engine.inputs.staged_requested(),
        std::slice::from_ref(&missing)
    );
    assert_eq!(engine.publish.plan().slots.len(), 0);
    let gaps: Vec<&str> = engine
        .inputs
        .staged_skips()
        .iter()
        .map(|skip| skip.subject.as_str())
        .collect();
    assert_eq!(gaps, [missing.to_string_lossy().as_ref()]);
}

/// One inventory pass over the engine, with the session stub.
fn tick_once(engine: &mut Engine) {
    let mut session = ScriptedSession::with_records([], 0);
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let mut tick_now = crate::attach::monotonic_ns;
    engine
        .refresh_inventory(
            &mut session,
            &mut true,
            &mut Vec::new(),
            &mut PendingViewRetirements::new(),
            &mut *collect,
            &mut PauseClosure::new(true),
            &mut tick_now,
        )
        .expect("a tick over listed files");
}

/// A staged file without hooks is queued work: the frame is not idle
/// while one is missing, so the batch that asks again keeps running.
#[test]
fn a_missing_staged_file_keeps_the_frame_busy() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.so");
    let engine = module_only_capture(std::slice::from_ref(&missing));
    assert!(
        !engine.discovery_shallow_idle(),
        "a missing listed file is queued work"
    );
}

/// The live loop reaches the retry through the discovery batch, which
/// module-only otherwise leaves before any refresh: a file that appears
/// is hooked by the batch itself.
#[test]
fn a_listed_file_that_appears_later_is_hooked_by_the_batch() {
    let dir = tempfile::tempdir().unwrap();
    let late = dir.path().join("late.so");
    let mut engine = module_only_capture(std::slice::from_ref(&late));
    assert_eq!(engine.publish.plan().slots.len(), 0);
    std::fs::copy(tabled_library(dir.path()), &late).expect("the provider appears");
    let mut session = ScriptedSession::with_records([], 0);
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let outcome = engine
        .apply_discovery_batch_with(
            &mut session,
            Vec::new(),
            0,
            true,
            false,
            &mut *collect,
            None,
        )
        .expect("a batch over listed files");
    assert!(outcome.changed, "the batch hooks the file");
    let hooked: BTreeSet<u64> = engine
        .publish
        .plan()
        .slots
        .iter()
        .map(|slot| slot.file_offset)
        .collect();
    assert!(!hooked.is_empty(), "the table hooks");
}

/// A listed file that is not there at startup is asked again every pass
/// (R19): when it appears, its table is hooked and its gap is gone.
#[test]
fn a_listed_file_that_appears_later_is_hooked() {
    let dir = tempfile::tempdir().unwrap();
    let late = dir.path().join("late.so");
    let mut engine = module_only_capture(std::slice::from_ref(&late));
    assert_eq!(engine.publish.plan().slots.len(), 0);
    std::fs::copy(tabled_library(dir.path()), &late).expect("the provider appears");
    tick_once(&mut engine);
    let hooked: BTreeSet<u64> = engine
        .publish
        .plan()
        .slots
        .iter()
        .map(|slot| slot.file_offset)
        .collect();
    let read: Vec<u64> = engine
        .learn
        .run_modules()
        .iter()
        .filter(|module| module.is_read_from_file())
        .flat_map(|module| module.tables.iter())
        .flat_map(|table| table.entries.iter())
        .map(|entry| entry.file_offset)
        .collect();
    assert_eq!(read.len(), 3, "the table in the file");
    for offset in &read {
        assert!(hooked.contains(offset), "hooked: {hooked:?}");
    }
    assert!(
        rows_about(&engine, &late).is_empty(),
        "the settled gap leaves the report"
    );
}

/// A listed file that is open for writing at startup is asked again
/// every pass: when the writer closes, its table is hooked (R24).
#[test]
fn a_listed_file_whose_writer_closes_is_hooked() {
    const TEST: &str = "discovery::engine::module_only::library_gap_tests::a_listed_file_whose_writer_closes_is_hooked";
    if !crate::test_support::isolation::enter(TEST, "writer-closes-is-hooked") {
        return;
    }
    p11scope_providers::guard::set_up(true, |_| {});
    let dir = tempfile::tempdir().unwrap();
    let busy = dir.path().join("busy.so");
    std::fs::copy(tabled_library(dir.path()), &busy).expect("the provider is there");
    let writer = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&busy)
        .expect("hold the provider open for writing");
    let mut engine = module_only_capture(std::slice::from_ref(&busy));
    assert_eq!(engine.publish.plan().slots.len(), 0);
    drop(writer);
    tick_once(&mut engine);
    let hooked: BTreeSet<u64> = engine
        .publish
        .plan()
        .slots
        .iter()
        .map(|slot| slot.file_offset)
        .collect();
    let read: Vec<u64> = engine
        .learn
        .run_modules()
        .iter()
        .filter(|module| module.is_read_from_file())
        .flat_map(|module| module.tables.iter())
        .flat_map(|table| table.entries.iter())
        .map(|entry| entry.file_offset)
        .collect();
    assert_eq!(read.len(), 3, "the table in the file");
    for offset in &read {
        assert!(hooked.contains(offset), "hooked: {hooked:?}");
    }
    assert!(
        rows_about(&engine, &busy).is_empty(),
        "the settled gap leaves the report"
    );
}

/// A staged file that appears later is hooked in scanning captures too:
/// the same retry runs before the walk.
#[test]
fn a_staged_file_that_appears_later_is_hooked_while_scanning() {
    let dir = tempfile::tempdir().unwrap();
    let members = dir.path().join("members");
    std::fs::create_dir(&members).unwrap();
    let late = dir.path().join("late.so");
    let mut engine = Engine::empty();
    engine.inputs.scope = crate::scope::cgroup(&members).expect("open scope directory");
    engine
        .inputs
        .set_staged_requested(std::slice::from_ref(&late));
    std::fs::copy(tabled_library(dir.path()), &late).expect("the provider appears");
    tick_once(&mut engine);
    let hooked: BTreeSet<u64> = engine
        .publish
        .plan()
        .slots
        .iter()
        .map(|slot| slot.file_offset)
        .collect();
    let read: Vec<u64> = engine
        .learn
        .run_modules()
        .iter()
        .filter(|module| module.is_read_from_file())
        .flat_map(|module| module.tables.iter())
        .flat_map(|table| table.entries.iter())
        .map(|entry| entry.file_offset)
        .collect();
    assert_eq!(read.len(), 3, "the table in the file");
    for offset in &read {
        assert!(hooked.contains(offset), "hooked: {hooked:?}");
    }
}

/// A listed library whose static table lives in another library: the
/// first (libsecond) holds the bodies, the second (libmade) holds the
/// table that points at them, like `tests/fixtures/module-only`.
fn forward_library(dir: &std::path::Path) -> (PathBuf, PathBuf) {
    let fixture = std::path::Path::new("tests/fixtures/module-only/provider.c");
    let second = dir.join("libsecond.so");
    let built = Command::new("cc")
        .args([
            "-shared",
            "-fPIC",
            "-DBACKEND",
            "-Wl,-soname,libsecond.so",
            "-o",
        ])
        .arg(&second)
        .arg(fixture)
        .status()
        .expect("run cc");
    assert!(built.success(), "cc failed for libsecond");
    let made = dir.join("libmade.so");
    let built = Command::new("cc")
        .args(["-shared", "-fPIC", "-DEXPORT_GFL", "-DFORWARD", "-o"])
        .arg(&made)
        .arg(fixture)
        .arg(format!("-L{}", dir.display()))
        .arg("-lsecond")
        .arg("-Wl,-rpath,$ORIGIN")
        .status()
        .expect("run cc");
    assert!(built.success(), "cc failed for libmade");
    (made, second)
}

/// When a listed file's table leads into a library that is not listed,
/// only the listed file is hooked, and the report names that library.
#[test]
fn a_table_that_leads_into_another_library_names_it() {
    let dir = tempfile::tempdir().unwrap();
    let (made, _second) = forward_library(dir.path());
    let engine = module_only_capture(std::slice::from_ref(&made));
    let names: BTreeSet<&str> = engine
        .publish
        .plan()
        .slots
        .iter()
        .flat_map(|slot| slot.names.iter().map(String::as_str))
        .collect();
    assert!(
        names.contains("C_GetFunctionList"),
        "the getter in the listed file hooks: {names:?}"
    );
    let [profile, metrics, trace] =
        crate::run::physical_gap_public_evidence_for_test(&engine).map(|evidence| {
            evidence["modules_skipped"]
                .as_array()
                .expect("modules_skipped")
                .iter()
                .map(|row| row.to_string())
                .collect::<Vec<_>>()
        });
    assert_eq!(profile, metrics);
    assert_eq!(profile, trace);
    assert!(
        profile.iter().any(|row| row.contains("libsecond.so")),
        "the report names the other library: {profile:?}"
    );
}

/// The engine a `profile --system --module-only` of these files starts with.
fn module_only_capture(files: &[PathBuf]) -> Engine {
    let args = crate::cli::CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: Vec::new(),
        exclude_modules: Vec::new(),
        manifests: Vec::new(),
        prearm_modules: Vec::new(),
        module_only: files.to_vec(),
        hooks: crate::discovery::hooks::HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::System,
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: crate::attach::BackendSelection::default(),
        count_internal_calls: false,
    };
    Engine::discover(&args, &crate::attach::Scope::System, None).expect("module-only discovery")
}

/// The `modules_skipped` rows about `path` in the profile, metrics and trace
/// reports, which must agree.
fn rows_about(engine: &Engine, path: &std::path::Path) -> Vec<String> {
    let [profile, metrics, trace] =
        crate::run::physical_gap_public_evidence_for_test(engine).map(|evidence| {
            evidence["modules_skipped"]
                .as_array()
                .expect("modules_skipped")
                .iter()
                .filter(|row| row["name"].as_str() == path.to_str())
                .map(|row| row["reason"].as_str().expect("reason").to_string())
                .collect::<Vec<_>>()
        });
    assert_eq!(profile, metrics);
    assert_eq!(profile, trace);
    profile
}

/// NSS's softoken exports only the functions that hand out its table, so
/// `--module-only` hooks none of the functions a program calls.
#[test]
fn a_listed_library_with_no_hooked_function_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let getters = library(
        dir.path(),
        "getters.so",
        &["C_GetFunctionList", "C_GetInterface"],
    );
    let part = library(
        dir.path(),
        "part.so",
        &["C_GetFunctionList", "C_Initialize"],
    );
    let names: Vec<&str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    let whole = library(dir.path(), "whole.so", &names);
    let engine = module_only_capture(&[getters.clone(), part.clone(), whole.clone()]);

    assert_eq!(
        rows_about(&engine, &getters),
        [
            "calls may be missing: no function table was found in it, and only the \
             functions that hand the table out are hooked"
        ]
    );
    assert_eq!(
        rows_about(&engine, &part),
        [format!(
            "calls may be missing: no function table was found in it, and the file \
             does not export {} of the standard functions",
            names.len() - 2
        )]
    );
    assert_eq!(rows_about(&engine, &whole), Vec::<String>::new());
}

/// A scan that found no table in a library files a loss about a "discovery
/// subject"; the library is named beside it. A function whose probe the kernel
/// refused names its library too.
#[test]
fn a_found_library_without_a_table_or_a_probe_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let names: Vec<&str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    let whole = library(dir.path(), "whole.so", &names);
    let mut engine = module_only_capture(std::slice::from_ref(&whole));
    let unread = dir.path().join("unread.so");
    engine.publish.plan.skipped.push(Skipped {
        subject: unread.to_str().unwrap().into(),
        reason: crate::discovery::scan::no_table_found_reason("/x/unread.so", false),
    });
    assert_eq!(
        rows_about(&engine, &unread),
        ["calls may be missing: its function table was not identified"]
    );

    let mut discovery = engine.publish.discovery().clone();
    let failed = [(engine.publish.plan.slots[0].index, "refused".to_string())];
    crate::render::add_library_gaps(&mut discovery, &engine.publish.plan, true, [], &failed, &[]);
    // The file exports the function whose probe was refused, so this is the
    // only row about it.
    let about_whole: Vec<&str> = discovery
        .modules_skipped
        .iter()
        .filter(|row| Some(row.name.as_str()) == whole.to_str())
        .map(|row| row.reason.as_str())
        .collect();
    assert_eq!(
        about_whole,
        ["calls may be missing: 1 function of it could not be hooked"]
    );
}

/// A look that ran out of time while proving a library names the library
/// beside the generic loss row: the operator sees which look at which file
/// gave no answer, in the profile, metrics and trace reports alike. A
/// refusal that is not a timeout, and a timeout without a path, name nothing.
#[test]
fn a_library_whose_proof_look_timed_out_is_named() {
    use crate::discovery::overlay_witness::{WitnessDiagnosis, WitnessStage};
    let dir = tempfile::tempdir().unwrap();
    let names: Vec<&str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    let whole = library(dir.path(), "whole.so", &names);
    let mut engine = module_only_capture(std::slice::from_ref(&whole));
    let stalled = dir.path().join("stalled.so");
    let look = |stage: WitnessStage| WitnessDiagnosis { stage }.enriched_reason();
    for stage in [
        WitnessStage::FdCensusTimeout,
        WitnessStage::AnchorOfferTimeout,
        WitnessStage::AnchorReconcileTimeout,
    ] {
        engine.publish.plan.skipped.push(Skipped {
            subject: stalled.to_str().unwrap().into(),
            reason: look(stage),
        });
    }
    assert_eq!(
        rows_about(&engine, &stalled),
        ["calls may be missing: the file-descriptor census timed out while proving this file"]
    );
    let exited = dir.path().join("exited.so");
    engine.publish.plan.skipped.push(Skipped {
        subject: exited.to_str().unwrap().into(),
        reason: look(WitnessStage::TargetExited),
    });
    assert_eq!(rows_about(&engine, &exited), Vec::<String>::new());
    engine.publish.plan.skipped.push(Skipped {
        subject: "device 1:2 inode 3".into(),
        reason: look(WitnessStage::FdCensusTimeout),
    });
    assert_eq!(
        rows_about(&engine, std::path::Path::new("device 1:2 inode 3")),
        Vec::<String>::new()
    );
}

/// Two listed paths are one file, as in two containers of one image. A new
/// library at one of them is not watched, and the report says so at its end.
#[test]
fn a_listed_path_that_leads_to_another_file_is_named() {
    for replaced in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (engine, first, second) = ended_capture_of_one_file(dir.path(), replaced);
        let told = |path: &std::path::Path| {
            let rows = rows_about(&engine, path).into_iter();
            rows.filter(|row| row.starts_with("calls may be missing: this path was named"))
                .count()
        };
        assert_eq!((told(&first), told(&second)), (0, usize::from(replaced)));
    }
}

/// A capture of one file under two paths that ran to its end. Before that
/// another file may come to the second path.
fn ended_capture_of_one_file(dir: &std::path::Path, replaced: bool) -> (Engine, PathBuf, PathBuf) {
    use crate::discovery::identity;
    let names: Vec<&str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    let first = library(dir, "first.so", &names);
    let second = dir.join("second.so");
    std::fs::copy(&first, &second).unwrap();
    let mut engine = module_only_capture(&[first.clone(), second.clone()]);
    identity::let_kernel_say_for_test(identity::ScriptedAnswer::OneFile);
    identity::let_files_be_new_for_test(&mut engine.publish.pinned);
    identity::let_files_be_on_an_overlay_for_test(&mut engine.publish.pinned);
    assert_eq!(identity::fold_newly_opened(&mut engine.publish.pinned).0, 1);
    if replaced {
        std::fs::write(dir.join("new.so"), "a new version").unwrap();
        std::fs::rename(dir.join("new.so"), &second).unwrap();
    }
    engine.finish_prearm_capture(
        &ScriptedSession::default(),
        crate::render::PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        Some(5000),
        &crate::metrics::KernelEvidence::default(),
        0,
        None,
        false,
        None,
    );
    (engine, first, second)
}

/// A listed path spelled with `..` names the same file as its pin: once
/// hooked it is not asked for again in every pass.
#[test]
fn a_listed_path_with_parent_steps_is_pinned_once() {
    let dir = tempfile::tempdir().unwrap();
    let tabled = tabled_library(dir.path());
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    let spelled = dir.path().join("sub/../tabled.so");
    let engine = module_only_capture(std::slice::from_ref(&spelled));
    assert!(
        !engine.publish.plan().slots.is_empty(),
        "hooked: {tabled:?}"
    );
    assert_eq!(engine.unhooked_staged_files(), Vec::<PathBuf>::new());
}

/// The gap of a file that appears later goes away however the listed path
/// was spelled.
#[test]
fn a_late_file_listed_with_a_double_slash_loses_its_gap() {
    let dir = tempfile::tempdir().unwrap();
    let spelled = PathBuf::from(format!("{}//late.so", dir.path().display()));
    let mut engine = module_only_capture(std::slice::from_ref(&spelled));
    let gaps = |engine: &Engine| {
        let kept = engine.inputs.staged_skips().len();
        let base = engine
            .cgroup
            .base_counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject.ends_with("late.so"))
            .count();
        (kept, base)
    };
    assert_eq!(gaps(&engine), (1, 1));
    std::fs::copy(tabled_library(dir.path()), &spelled).expect("the provider appears");
    tick_once(&mut engine);
    assert!(!engine.publish.plan().slots.is_empty());
    assert_eq!(gaps(&engine), (0, 0));
    assert_eq!(engine.unhooked_staged_files(), Vec::<PathBuf>::new());
}

/// A refused pin budget is one row, not one row each pass.
#[test]
fn a_refused_pin_budget_is_named_once() {
    let dir = tempfile::tempdir().unwrap();
    let members = dir.path().join("members");
    std::fs::create_dir(&members).unwrap();
    let many: Vec<PathBuf> = (0..600)
        .map(|index| dir.path().join(format!("missing-{index}.so")))
        .collect();
    let mut engine = Engine::empty();
    engine.inputs.scope = crate::scope::cgroup(&members).expect("open scope directory");
    engine.inputs.set_staged_requested(&many);
    tick_once(&mut engine);
    tick_once(&mut engine);
    let rows: Vec<&Skipped> = engine
        .publish
        .counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == "staged files")
        .collect();
    assert_eq!(rows.len(), 1, "{rows:?}");
}

/// The provider of the module-only cells, built with `defines`.
fn cell_provider(dir: &std::path::Path, file: &str, defines: &[&str]) -> PathBuf {
    let so = dir.join(file);
    let built = Command::new("cc")
        .args(["-shared", "-fPIC", "-fno-ipa-icf", "-o"])
        .arg(&so)
        .args(defines)
        .arg("tests/fixtures/module-only/provider.c")
        .status()
        .expect("run cc");
    assert!(built.success(), "cc failed for {file}");
    so
}

/// A program can ask a file with a fixed 2.40 table for interfaces and get a
/// 3.0 table built while running: none of its functions has a hook.
#[test]
fn a_library_whose_interfaces_have_no_table_in_the_file_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let mixed = cell_provider(
        dir.path(),
        "mixed.so",
        &["-DEXPORT_GFL", "-DEXPORT_GI", "-DHEAP_300"],
    );
    let fixed = cell_provider(dir.path(), "fixed.so", &["-DEXPORT_GFL", "-DEXPORT_GI"]);
    let engine = module_only_capture(&[mixed.clone(), fixed.clone()]);
    assert_eq!(
        rows_about(&engine, &mixed),
        [
            "calls may be missing: it hands out interfaces, and no 3.x function table \
          was found in it"
        ]
    );
    assert_eq!(rows_about(&engine, &fixed), Vec::<String>::new());
}

/// A program that asked for the table and called nothing else in the file
/// may be calling through a table that has no hooks.
#[test]
fn a_library_of_which_only_the_table_getter_was_called_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let fixed = cell_provider(dir.path(), "fixed.so", &["-DEXPORT_GFL"]);
    let engine = module_only_capture(std::slice::from_ref(&fixed));
    let plan = engine.publish.plan();
    let rows = |called: &[&str]| {
        let reports: Vec<_> = (plan.slots.iter())
            .map(|slot| {
                let calls = u64::from(called.iter().any(|name| slot.names == [*name]));
                let stats = p11scope_ebpf_common::SlotStats {
                    entered: calls,
                    returned: calls,
                    ..p11scope_ebpf_common::SlotStats::ZERO
                };
                crate::metrics::slot_report(plan, slot, stats, Default::default(), 0)
            })
            .collect();
        let mut discovery = engine.publish.discovery().clone();
        crate::render::add_library_gaps(&mut discovery, plan, true, [], &[], &reports);
        discovery.modules_skipped.len()
    };
    assert_eq!(rows(&[]), 0);
    assert_eq!(rows(&["C_GetFunctionList", "C_GetSlotList"]), 0);
    assert_eq!(rows(&["C_GetFunctionList"]), 1);
}

/// One batch after a look at the pinned files.
/// A list that the file itself calls a vendor's has its own order: its
/// functions are hooked without standard names.
#[test]
fn a_vendor_list_of_a_listed_file_gets_no_standard_names() {
    let dir = tempfile::tempdir().unwrap();
    let so = cell_provider(dir.path(), "vendor.so", &["-DEXPORT_GFL", "-DVENDOR_LIST"]);
    let engine = module_only_capture(std::slice::from_ref(&so));
    let plan = engine.publish.plan();
    let active = || plan.slots.iter().filter(|slot| plan.is_active(slot.index));
    let signs = active().filter(|slot| slot.names.iter().any(|name| name == "C_SignInit"));
    assert_eq!(signs.count(), 1, "the standard list alone names it");
    // The other list's 68 are hooked all the same.
    let unnamed = active().filter(|slot| slot.names.iter().all(|name| name == "unknown"));
    assert_eq!(unnamed.count(), 68);
}

/// A second export name of one function, in NSS's spelling, is no second
/// function: its calls are not doubtful and its arguments are read.
#[test]
fn another_spelling_of_a_function_is_no_second_name() {
    let dir = tempfile::tempdir().unwrap();
    let so = cell_provider(dir.path(), "nss.so", &["-DNSS_ALIAS"]);
    let engine = module_only_capture(std::slice::from_ref(&so));
    let plan = engine.publish.plan();
    let getter = (plan.slots.iter())
        .find(|slot| {
            plan.is_active(slot.index)
                && slot
                    .names
                    .iter()
                    .any(|name| name.ends_with("GetFunctionList"))
        })
        .expect("the getter is hooked");
    assert_eq!(getter.names, ["C_GetFunctionList"]);
    assert!(!getter.aliased && !getter.semantic_ambiguous, "{getter:?}");
}

/// A plain `--module` capture of everything whose names a scan has matched
/// already, as with a container's library under the same path.
fn capture_of_matched_names(hints: &[PathBuf]) -> Engine {
    // This computer's own root stands for the host's.
    crate::discovery::named_files::host_root::set("/");
    let mut engine = Engine::empty();
    engine.inputs.set_inventory_selection(
        Scope::System,
        crate::discovery::hooks::HookRegistry::builtin(),
        hints.to_vec(),
    );
    for hint in hints {
        engine.budget.module_sightings().used(hint);
    }
    engine.inputs.set_hint_staged(hints.to_vec());
    crate::discovery::engine::initial_plan::pin_staged(&mut engine, &Scope::System, hints)
        .expect("the host's files are staged");
    super::finish_discovered_plan(&mut engine).expect("a plan");
    engine
}

/// The report's gap rows about `path`.
fn gaps_about(engine: &Engine, path: &std::path::Path) -> usize {
    let path = path.to_string_lossy();
    let counters = &engine.publish.counters;
    let base = &engine.cgroup.base_counters().object_skips;
    (counters.object_skips.iter().chain(base))
        .chain(&engine.publish.plan().skipped)
        .filter(|skip| skip.subject == path)
        .count()
}

fn has_hooks(engine: &Engine, path: &std::path::Path) -> bool {
    let plan = engine.publish.plan();
    let mut modules = plan.modules.iter();
    modules.any(|module| {
        std::path::Path::new(&module.path) == path
            && (plan.slots.iter())
                .any(|slot| plan.is_active(slot.index) && slot.module_ids.contains(&module.id))
    })
}

/// The host has no file of the matched name, or one that is hooked: nothing is
/// missing, so there is no gap and no doubt.
#[test]
fn a_matched_module_name_makes_no_gap_for_an_absent_or_hooked_host_file() {
    let dir = tempfile::tempdir().unwrap();
    let hints = [tabled_library(dir.path()), dir.path().join("absent.so")];
    let engine = capture_of_matched_names(&hints);
    assert_eq!(gaps_about(&engine, &hints[1]), 0);
    assert_eq!(engine.publish.counters.uncorroborated, 0);
    assert_eq!(engine.unhooked_staged_files(), Vec::<PathBuf>::new());
}

/// The same path in a container says nothing of the host's own file: while
/// that one cannot be hooked, a program of the host can use it unseen.
#[test]
fn a_matched_module_name_keeps_the_gap_of_a_host_file_that_cannot_be_read() {
    const TEST: &str = "discovery::engine::module_only::library_gap_tests::a_matched_module_name_keeps_the_gap_of_a_host_file_that_cannot_be_read";
    if !crate::test_support::isolation::enter(TEST, "matched-name-writer") {
        return;
    }
    p11scope_providers::guard::set_up(true, |_| {});
    let dir = tempfile::tempdir().unwrap();
    let hint = tabled_library(dir.path());
    let writer = std::fs::OpenOptions::new()
        .append(true)
        .open(&hint)
        .expect("a writer");
    let mut engine = capture_of_matched_names(std::slice::from_ref(&hint));
    assert!(gaps_about(&engine, &hint) > 0);
    assert_eq!(engine.unhooked_staged_files(), std::slice::from_ref(&hint));
    tick_once(&mut engine);
    assert!(gaps_about(&engine, &hint) > 0);
    drop(writer);
    tick_once(&mut engine);
    assert!(has_hooks(&engine, &hint));
    // The pin gap goes; what was not counted before stays said.
    let still = (engine.publish.counters.object_skips.iter())
        .any(|skip| skip.reason.contains("open for writing"));
    assert!(!still, "{:?}", engine.publish.counters.object_skips);
}

/// A host file that appears after the start is hooked like any listed file.
#[test]
fn a_matched_module_name_still_hooks_a_host_file_that_appears_later() {
    let dir = tempfile::tempdir().unwrap();
    let hint = dir.path().join("late.so");
    let mut engine = capture_of_matched_names(std::slice::from_ref(&hint));
    assert_eq!(gaps_about(&engine, &hint), 0);
    std::fs::copy(tabled_library(dir.path()), &hint).expect("the provider appears");
    assert_eq!(engine.unhooked_staged_files(), std::slice::from_ref(&hint));
    tick_once(&mut engine);
    assert!(has_hooks(&engine, &hint));
}

mod rewritten;
