//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A library that hands out its tables under NSS's names as well as the
//! standard ones: every one of the nine getters is hooked, each with the
//! arguments of its own kind.
use super::*;

/// Nine functions at nine places, named as `libsoftokn3.so` names its getters.
fn library_with_nine_getters(dir: &Path) -> PathBuf {
    let mut source = String::new();
    let mut number = 0;
    for prefix in ["C_", "NSC_", "FC_"] {
        for getter in ["GetFunctionList", "GetInterfaceList", "GetInterface"] {
            number += 1;
            source += &format!(
                "static int t{number}; unsigned long {prefix}{getter}(void **table) \
                 {{ *table = &t{number}; return 0; }}\n"
            );
        }
    }
    let input = dir.join("nine.c");
    std::fs::write(&input, source).unwrap();
    let library = dir.join("libnine.so");
    let built = std::process::Command::new("gcc")
        .args(["-shared", "-fPIC", "-O1", "-fno-ipa-icf", "-o"])
        .arg(&library)
        .arg(&input)
        .status()
        .unwrap();
    assert!(built.success());
    library
}

#[test]
fn every_getter_of_an_nss_library_is_hooked() {
    let dir = tempfile::tempdir().unwrap();
    let library = library_with_nine_getters(dir.path());
    let mut process = LazyLoader::spawn(dir.path(), &library);
    process.send(b'L');
    process.wait_for(b"P11SCOPE_LAZY loaded\n");
    let pid = process.pid();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(pid);
    engine.view_table.ids.set_next(1);
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
    let found = {
        let request = ScanRequest {
            pid,
            hints: std::slice::from_ref(&library),
            hooks: engine.inputs.hooks(),
        };
        let mut budget = CaptureWorkBudget::default();
        let outcome = crate::discovery::scan::scan_process_view(&request, &view, &mut budget);
        let outcome = outcome.unwrap();
        let mut modules = outcome.modules().iter();
        modules
            .find(|module| Path::new(&module.path) == library)
            .expect("the library is mapped")
            .clone()
    };
    let pins = pin_test_module(&view, &found);
    engine.view_table.views.push(view);
    let candidate = engine
        .live_candidate(pins, vec![found], Vec::new())
        .unwrap();
    let mut session = ScriptedSession::default();
    session.dynamic_attach_reports_added = true;
    let mut allowed = true;
    let mut pending = PendingViewRetirements::new();
    let outcome = engine.apply_candidate(&mut session, candidate, &mut allowed, false, &[]);
    assert!(outcome.unwrap().accepted());
    engine
        .arm_loader_or_partial(0, &mut session, &mut allowed, &mut pending)
        .unwrap();
    engine.attach_initial_exports(
        &mut session,
        &mut allowed,
        &mut pending,
        &mut PauseClosure::new(true),
    );
    let places: BTreeSet<_> = (session.dynamic_export_links.iter())
        .map(|(_, _, offset, _, _)| *offset)
        .collect();
    assert_eq!(places.len(), 9, "{:?}", session.dynamic_export_links);
    for abi in [
        HookAbi::FunctionList,
        HookAbi::InterfaceList,
        HookAbi::Interface,
    ] {
        let links = session.dynamic_export_links.iter();
        let of_this_kind = links.filter(|(.., kind)| *kind == abi).count();
        assert_eq!(of_this_kind, 3, "{abi:?}");
    }
}
