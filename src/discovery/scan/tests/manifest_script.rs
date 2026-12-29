//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What `scripts/p11scope-manifest.py` writes, read by the product's own
//! manifest reader and compared with the tables that p11scope finds itself.
use super::*;
use crate::discovery::engine::parse_manifest_text;
use crate::discovery::identity::pin_manifest_objects;
use crate::discovery::scan::{ScanRequest, scan_process_view};
use crate::process::ProcessView;
use p11scope_manifest::manifest::{Manifest, Resolution};
use scopekit_procfs::maps::Device;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

fn installed(candidates: &[&str]) -> PathBuf {
    let found = candidates.iter().map(PathBuf::from).find(|it| it.exists());
    found.unwrap_or_else(|| panic!("none of {candidates:?} is installed"))
}

fn written(file: &Path, into: &Path) -> Manifest {
    let out = into.join("manifest.json");
    let run = Command::new("python3")
        .args(["-I", "-S"])
        .arg(repo("scripts/p11scope-manifest.py"))
        .arg(file)
        .args(["--force", "-o"])
        .arg(&out)
        .output()
        .unwrap();
    assert!(run.status.success(), "{run:?}");
    let text = std::fs::read_to_string(&out).unwrap();
    let manifest = parse_manifest_text(&text, &out).unwrap();
    assert_eq!(
        crate::manifest_input::validate_structure(&manifest),
        Vec::<String>::new()
    );
    // The reader opens the file and accepts its identity.
    pin_manifest_objects(&manifest).unwrap();
    manifest
}

/// Every place that the manifest names, by function.
fn places(manifest: &Manifest) -> BTreeMap<&str, BTreeSet<u64>> {
    let functions = manifest
        .surfaces
        .iter()
        .flat_map(|surface| &surface.functions)
        .map(|function| (function.name.as_str(), &function.resolution));
    let getters = manifest
        .getters
        .iter()
        .map(|getter| (getter.name.as_str(), &getter.resolution));
    let mut found = BTreeMap::<&str, BTreeSet<u64>>::new();
    for (name, resolution) in functions.chain(getters) {
        if let Resolution::Resolved { file_offset, .. } = resolution {
            found.entry(name).or_default().insert(*file_offset);
        }
    }
    found
}

fn library_tables(path: &Path) -> ScannedModule {
    let file = File::open(path).unwrap();
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 4242,
    };
    let hooks = HookRegistry::builtin();
    let view = ProcessViewId::for_test(7);
    let mut search =
        FileTableSearch::start(&file, key, path.to_str().unwrap(), &hooks, view).unwrap();
    while !search.step(&file, 1024 * 1024) {}
    search.finish().0.unwrap()
}

/// Each function of a table that was found is among the places of its name.
fn assert_holds(manifest: &Manifest, module: &ScannedModule) {
    let places = places(manifest);
    let table = module
        .tables
        .iter()
        .max_by_key(|table| table.entries.len())
        .unwrap();
    assert!(table.entries.len() >= 68);
    for entry in &table.entries {
        assert!(
            places
                .get(entry.name)
                .is_some_and(|it| it.contains(&entry.file_offset)),
            "{}: {:#x} is not in {:?}",
            entry.name,
            entry.file_offset,
            places.get(entry.name)
        );
    }
}

#[test]
fn the_script_names_the_functions_of_softhsm_where_its_table_has_them() {
    let provider = installed(&[
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib64/pkcs11/libsofthsm2.so",
    ]);
    let provider = provider.canonicalize().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let manifest = written(&provider, dir.path());
    assert_holds(&manifest, &library_tables(&provider));
    assert!(manifest.getters.is_empty());
}

/// Without its debug file NSS names only getters; with it, all of its tables.
#[test]
fn the_script_reads_nss_softokn() {
    let provider = installed(&[
        "/usr/lib/x86_64-linux-gnu/libsoftokn3.so",
        "/usr/lib/x86_64-linux-gnu/nss/libsoftokn3.so",
        "/usr/lib64/libsoftokn3.so",
    ]);
    let provider = provider.canonicalize().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let manifest = written(&provider, dir.path());
    if manifest.getters.is_empty() {
        assert_holds(&manifest, &library_tables(&provider));
        return;
    }
    let file = File::open(&provider).unwrap();
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 4242,
    };
    let hooks = HookRegistry::builtin();
    let view = ProcessViewId::for_test(7);
    let search =
        FileTableSearch::start(&file, key, provider.to_str().unwrap(), &hooks, view).unwrap();
    // Every exported getter is a place of its standard name: NSS_GetX of C_GetX.
    let places = places(&manifest);
    for (name, offset) in &search.facts.definition_exports {
        let standard = format!("C_{}", name.split_once('_').unwrap().1);
        assert!(
            places[standard.as_str()].contains(offset),
            "{name}: {places:?}"
        );
    }
}

#[test]
fn the_script_names_the_getters_of_a_program_with_a_built_in_provider() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("app");
    let built = Command::new("cc")
        .args(["-std=c11", "-O2", "-o"])
        .arg(&program)
        .arg(repo("tests/fixtures/manifest-getter/static_getter_app.c"))
        .status()
        .unwrap();
    assert!(built.success());
    let program = program.canonicalize().unwrap();
    let manifest = written(&program, dir.path());

    // The program's tables as p11scope finds them in the running program.
    let mut running = Command::new(&program)
        .args(["1", "both"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(running.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert!(ready.starts_with("READY"), "{ready}");
    let hooks = HookRegistry::builtin();
    let view = ProcessView::open(ProcessViewId::for_test(0), running.id()).unwrap();
    let request = ScanRequest {
        pid: running.id(),
        hints: std::slice::from_ref(&program),
        hooks: &hooks,
    };
    let scanned = scan_process_view(&request, &view, &mut CaptureWorkBudget::default());
    running.kill().unwrap();
    running.wait().unwrap();
    let scanned = scanned.unwrap();

    let places = places(&manifest);
    assert_eq!(places.len(), 3, "{places:?}");
    let mut checked = 0;
    for entry in scanned.modules()[0]
        .tables
        .iter()
        .flat_map(|it| &it.entries)
    {
        if let Some(offsets) = places.get(entry.name) {
            assert!(offsets.contains(&entry.file_offset), "{}", entry.name);
            checked += 1;
        }
    }
    assert!(checked > 0, "no table of the program holds a getter");
}

/// The script knows the same functions, in the same order, as p11scope does.
#[test]
fn the_script_has_the_list_of_functions_of_p11scope() {
    const PRINT: &str = "import importlib.util as u, sys\n\
        spec = u.spec_from_file_location('script', sys.argv[1])\n\
        script = u.module_from_spec(spec)\n\
        spec.loader.exec_module(script)\n\
        print(*script.FUNCTIONS)\n\
        print(*script.GETTERS)\n\
        print(*script.PREFIXES)\n\
        print(*(form or '-' for form in script.FORMS))";
    let run = Command::new("python3")
        .args(["-I", "-B", "-c", PRINT])
        .arg(repo("scripts/p11scope-manifest.py"))
        .output()
        .unwrap();
    assert!(run.status.success(), "{run:?}");
    let text = String::from_utf8(run.stdout).unwrap();
    let mut lines = text.lines().map(|line| line.split(' ').collect::<Vec<_>>());
    assert_eq!(
        lines.next().unwrap(),
        p11scope_file_functions::function_names()
    );
    assert_eq!(
        lines.next().unwrap(),
        p11scope_file_functions::STANDARD_GETTER_NAMES
    );
    assert_eq!(lines.next().unwrap(), p11scope_file_functions::PREFIXES);
    assert_eq!(
        lines.next().unwrap(),
        ["-", p11scope_file_functions::FORMS[1]]
    );
}

/// A function exported under its name and held by a table under another symbol
/// stands at two places, and both are hooked.
#[test]
fn every_place_of_a_name_is_hooked() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("two.c");
    std::fs::write(
        &source,
        "static __attribute__((noinline, used)) int C_GetInfoV2(void) { return 1; }\n\
         int C_GetInfo(void) { return 2; }\n\
         int (*table[])(void) = { C_GetInfoV2 };\n",
    )
    .unwrap();
    let library = dir.path().join("two.so");
    let built = Command::new("cc")
        .args(["-shared", "-fPIC", "-O2", "-o"])
        .arg(&library)
        .arg(&source)
        .status()
        .unwrap();
    assert!(built.success());
    let library = library.canonicalize().unwrap();
    let manifest = written(&library, dir.path());
    let named = places(&manifest)["C_GetInfo"].clone();
    assert_eq!(named.len(), 2, "{named:?}");
    assert!(crate::manifest_input::claims_no_table(&manifest));

    let pinned = pin_manifest_objects(&manifest).unwrap();
    // As every command does before it plans: the file as this capture sees it.
    let mut planned = manifest.clone();
    crate::discovery::engine::retarget_to_pins(
        &mut planned,
        &[],
        &crate::discovery::identity::PinnedObjects::empty(),
        &pinned,
    );
    let hooked: BTreeSet<u64> =
        crate::plan::operator_target_keys(std::slice::from_ref(&planned), &[], &pinned)
            .into_values()
            .flatten()
            .map(|key| key.file_offset)
            .collect();
    assert_eq!(hooked, named);

    // What the table holds and what the manifest says differ by the exported
    // place: no contradiction. A place that neither explains is one.
    use crate::discovery::engine::targets_agree_for_test;
    let object = pinned.id_for_path(&manifest.module_path).unwrap();
    // The places the manifest names, each under its name, as a table of the
    // scan would give them.
    let own: BTreeSet<_> = (manifest.surfaces.iter())
        .flat_map(|surface| &surface.functions)
        .filter_map(|function| match function.resolution {
            Resolution::Resolved { file_offset, .. } => {
                Some((object, (function.name.clone(), file_offset)))
            }
            _ => None,
        })
        .collect();
    let exported = crate::discovery::scan::exported_places(&pinned, object);
    assert_eq!(exported.len(), 1, "{exported:?}");
    let (name, exported) = exported.first().unwrap().clone();
    let held: BTreeSet<_> = (own.iter())
        .filter(|(_, (_, offset))| *offset != exported)
        .cloned()
        .collect();
    let answer = |scan: &BTreeSet<_>, manifest: &Manifest| {
        targets_agree_for_test(&pinned, scan, manifest, &own)
    };
    // Only the places at these offsets, none when empty.
    let only = |offsets: &[u64]| {
        let mut manifest = manifest.clone();
        manifest.surfaces[0].functions.retain(|function| {
            matches!(&function.resolution,
                     Resolution::Resolved { file_offset, .. } if offsets.contains(file_offset))
        });
        manifest
    };
    // The table holds the other place and the file explains the exported one.
    assert_eq!(answer(&held, &manifest), "agreed");
    // The static place is in no table and is not exported.
    let other = BTreeSet::from([(object, (name, exported + 16))]);
    assert_eq!(answer(&other, &manifest), "conflict");
    // Exports explain a place, they confirm none.
    let exports = only(&[exported]);
    assert_eq!(
        [
            answer(&BTreeSet::new(), &exports),
            answer(&held, &exports),
            answer(&held, &only(&[])),
        ],
        ["scan_empty", "uncorroborated", "uncorroborated"]
    );
    let mut moved = manifest.clone();
    for function in &mut moved.surfaces[0].functions {
        if let Resolution::Resolved { file_offset, .. } = &mut function.resolution
            && *file_offset == exported
        {
            *file_offset += 16;
        }
    }
    assert_eq!(answer(&held, &moved), "conflict");
}

/// Without a debug file NSS has a getter of each name three times; all nine are
/// kept, and p11scope accepts them.
#[test]
fn the_script_names_the_nine_getters_of_nss() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("nine.c");
    let code: String = p11scope_file_functions::GETTERS
        .iter()
        .enumerate()
        .map(|(n, (name, _))| {
            format!("int {name}(void) {{ static volatile int n; return ++n + {n}; }}\n")
        })
        .collect();
    std::fs::write(&source, code).unwrap();
    let library = dir.path().join("nine.so");
    let built = Command::new("cc")
        .args(["-shared", "-fPIC", "-O2", "-o"])
        .arg(&library)
        .arg(&source)
        .status()
        .unwrap();
    assert!(built.success());
    let manifest = written(&library.canonicalize().unwrap(), dir.path());
    assert_eq!(manifest.getters.len(), 9, "{:?}", manifest.getters);
}

/// A manifest of another build of the library is not used at all, even with the
/// same build ID: the SHA-256 of the whole file decides. So its places never
/// get a hook inside another function.
#[test]
fn a_manifest_of_another_build_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("lib.c");
    let library = dir.path().join("lib.so");
    let build = |code: &str| {
        std::fs::write(&source, code).unwrap();
        let built = Command::new("cc")
            .args([
                "-shared",
                "-fPIC",
                "-O2",
                "-Wl,--build-id=0x0123456789abcdef",
            ])
            .arg("-o")
            .arg(&library)
            .arg(&source)
            .status()
            .unwrap();
        assert!(built.success());
    };
    build("int C_GetInfo(void) { return 1; }\n");
    let manifest = written(&library.canonicalize().unwrap(), dir.path());
    build("int first(void) { return 7; }\nint C_GetInfo(void) { return 1; }\n");
    let Err(refused) = pin_manifest_objects(&manifest) else {
        panic!("a manifest of another build was pinned");
    };
    assert!(format!("{refused:?}").contains("sha256"), "{refused:?}");
}

/// A library of two functions, both exported, with a table that names each at
/// its own place: the manifest that exchanges the two names agrees with
/// neither the table nor the exports.
#[test]
fn a_right_place_under_the_wrong_name_is_a_disagreement() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("two.c");
    std::fs::write(
        &source,
        "int C_GetInfo(void) { return 1; }\nint C_GetSlotList(void) { return 2; }\n",
    )
    .unwrap();
    let library = dir.path().join("two.so");
    let built = Command::new("cc")
        .args(["-shared", "-fPIC", "-O2", "-o"])
        .arg(&library)
        .arg(&source)
        .status()
        .unwrap();
    assert!(built.success());
    let library = library.canonicalize().unwrap();
    let mut manifest = written(&library, dir.path());
    let pinned = pin_manifest_objects(&manifest).unwrap();
    let object = pinned.id_for_path(&manifest.module_path).unwrap();
    let places = |manifest: &Manifest| -> BTreeSet<_> {
        (manifest.surfaces.iter())
            .flat_map(|surface| &surface.functions)
            .filter_map(|function| match function.resolution {
                Resolution::Resolved { file_offset, .. } => {
                    Some((object, (function.name.clone(), file_offset)))
                }
                _ => None,
            })
            .collect()
    };
    let table = places(&manifest);
    use crate::discovery::engine::targets_agree_for_test;
    let answer =
        |manifest: &Manifest| targets_agree_for_test(&pinned, &table, manifest, &places(manifest));
    assert_eq!(answer(&manifest), "agreed");
    for function in &mut manifest.surfaces[0].functions {
        if matches!(function.resolution, Resolution::Resolved { .. }) {
            function.name = match function.name.as_str() {
                "C_GetInfo" => "C_GetSlotList".into(),
                _ => "C_GetInfo".into(),
            };
        }
    }
    assert_eq!(answer(&manifest), "conflict");
}

/// A place in the middle of a function gets no hook (it would kill the
/// program); the other places of the manifest stay, and a manifest with such a
/// place is never confirmed.
#[test]
fn a_place_inside_a_function_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("two.c");
    std::fs::write(
        &source,
        "int C_GetInfo(int a) { return a * 3 + 1; }\nint C_Sign(int a) { return a * 5 + 2; }\n",
    )
    .unwrap();
    let library = dir.path().join("two.so");
    let built = Command::new("cc")
        .args(["-shared", "-fPIC", "-O2", "-o"])
        .arg(&library)
        .arg(&source)
        .status()
        .unwrap();
    assert!(built.success());
    let library = library.canonicalize().unwrap();
    let mut manifest = written(&library, dir.path());
    let pinned = pin_manifest_objects(&manifest).unwrap();
    let object = pinned.id_for_path(&manifest.module_path).unwrap();
    let table: BTreeSet<_> = (manifest.surfaces[0].functions.iter())
        .filter_map(|function| match function.resolution {
            Resolution::Resolved { file_offset, .. } => {
                Some((object, (function.name.clone(), file_offset)))
            }
            _ => None,
        })
        .collect();
    for function in &mut manifest.surfaces[0].functions {
        if function.name == "C_GetInfo"
            && let Resolution::Resolved { file_offset, .. } = &mut function.resolution
        {
            *file_offset += 1;
        }
    }
    assert!(
        pin_manifest_objects(&manifest).is_err(),
        "a place in the middle of an instruction was accepted"
    );
    let pinning = crate::discovery::identity::pin_manifest_objects_deferred(&manifest).unwrap();
    assert_eq!(pinning.refused.len(), 1, "{:?}", pinning.refused);
    assert!(pinning.refused[0].reason.contains("C_GetInfo"));
    let states: Vec<_> = (pinning.manifest.surfaces[0].functions.iter())
        .filter(|function| ["C_GetInfo", "C_Sign"].contains(&function.name.as_str()))
        .map(|function| matches!(function.resolution, Resolution::Resolved { .. }))
        .collect();
    assert_eq!(states, [false, true]);
    use crate::discovery::engine::targets_agree_for_test;
    let kept: BTreeSet<_> = (table.iter())
        .filter(|(_, (name, _))| name == "C_Sign")
        .cloned()
        .collect();
    assert_eq!(
        targets_agree_for_test(&pinned, &table, &pinning.manifest, &kept),
        "conflict"
    );
}
