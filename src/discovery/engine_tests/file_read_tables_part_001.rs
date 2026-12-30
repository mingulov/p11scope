// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

/// A provider that exports every function. `table` is what it hands out: a
/// table of the exported functions, one of functions that nothing names, or
/// one that is made at run time.
pub(super) fn full_provider(
    dir: &std::path::Path,
    version: &str,
    more: &str,
    table: &str,
) -> PathBuf {
    let names: Vec<_> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|it| it.name)
        .collect();
    let mut source = String::from("struct list;\n");
    for (at, name) in names.iter().enumerate() {
        if *name != "C_GetFunctionList" {
            source += &format!("unsigned long {name}(void) {{ return {at}; }}\n");
            source += &format!("static unsigned long own_{name}(void) {{ return {at} + 99; }}\n");
        }
    }
    source += "unsigned long C_GetFunctionList(struct list **out);\n";
    source += &format!(
        "struct list {{ unsigned long version; void *slots[68]; }};\n\
         {more}\n{}\n",
        match table {
            "exported" | "own" => format!(
                "struct list table = {{ {version}, {{ {} }} }};\n\
                 unsigned long C_GetFunctionList(struct list **out) {{ *out = &table; return 0; }}",
                names
                    .iter()
                    .map(|name| match *name {
                        "C_GetFunctionList" => format!("(void *){name}"),
                        _ if table == "own" => format!("(void *)own_{name}"),
                        _ => format!("(void *){name}"),
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            _ => "static struct list later;\n\
                  unsigned long C_GetFunctionList(struct list **out) { *out = &later; return 0; }"
                .to_string(),
        }
    );
    let c = dir.join("full.c");
    std::fs::write(&c, source).unwrap();
    let library = dir.join("libfull.so");
    let built = std::process::Command::new("cc")
        .args(["-shared", "-fPIC", "-O1", "-w", "-o"])
        .arg(&library)
        .arg(&c)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    library
}

/// `run` stops a program at this library. Its exports are hooked, and the
/// search in the file goes on until the limit, as in a large one.
fn stopped_during_the_search(library: &std::path::Path) -> (Engine, ScriptedSession) {
    let mut process = LazyLoader::spawn(library.parent().unwrap(), library);
    process.send(b'L');
    process.wait_for(b"P11SCOPE_LAZY loaded\n");
    let mut io = ScriptedMemberStops::default();
    stopped_at(&mut io, process.pid(), library, 1);
    let mut engine = member_stop_engine();
    engine.set_scope_start_ns(Some(1));
    engine.owned_run.pause_owned_batch = true;
    let mut session = attaching_session();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    let key = engine.inputs.prearm_input.as_ref().unwrap().inputs[0].key;
    engine.learn.run_learned_modules.clear();
    engine.search_file(key, &library.to_string_lossy());
    engine.owned_run.pause_owned_batch = false;
    engine.apply_learned_staging(&mut session);
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(engine.member_stops_held(), "its table can lead elsewhere");
    let limit = crate::discovery::engine::member_stop::MEMBER_STOP_HOLD_NS;
    engine.service_member_stops(&mut io, &mut session, Some(limit + 1));
    assert!(!engine.member_stops_held());
    assert_eq!(engine.member_stop_stats_for_test().attached_resumes, 1);
    (engine, session)
}

#[test]
fn a_search_past_the_limit_costs_nothing_where_all_is_exported() {
    let dir = tempfile::tempdir().unwrap();
    let library = full_provider(dir.path(), "0x2802", "", "exported");
    let (mut engine, mut session) = stopped_during_the_search(&library);
    engine.go_on_with_file_tables_for(std::time::Duration::from_secs(60));
    assert_eq!(engine.learn.files_searched(), 0);
    engine.apply_learned_staging(&mut session);
    engine.shutdown_file_learning();
    let line = sentence(&mut engine, &session);
    let told = (rows(&engine), line);
    assert_eq!(told, ([false; 3], None), "all exports were hooked");
}

/// It exports every function, but its table leads to others. The first turn
/// after the program went on finds that.
#[test]
fn a_table_that_leads_past_the_exports_is_late() {
    let dir = tempfile::tempdir().unwrap();
    let library = full_provider(dir.path(), "0x2802", "", "own");
    let (mut engine, mut session) = stopped_during_the_search(&library);
    engine.go_on_with_file_tables_for(std::time::Duration::from_secs(60));
    assert_eq!(engine.learn.files_searched(), 0);
    engine.apply_learned_staging(&mut session);
    let plan = &engine.publish.plan;
    let slots = plan.slots.iter();
    let hooked = slots.filter(|slot| plan.is_active(slot.index)).count();
    assert_eq!(hooked, 68 + 67);
    engine.shutdown_file_learning();
    assert_eq!(rows(&engine), [false, false, true]);
    let line = sentence(&mut engine, &session).unwrap_or_default();
    assert!(line.contains(&*library.to_string_lossy()), "{line}");
}

/// The capture ends before the search, so nobody knows where the table leads.
#[test]
fn a_search_that_the_end_cuts_off_is_a_gap() {
    let dir = tempfile::tempdir().unwrap();
    let library = full_provider(dir.path(), "0x2802", "", "own");
    let (mut engine, session) = stopped_during_the_search(&library);
    assert_eq!(engine.learn.files_searched(), 1);
    engine.shutdown_file_learning();
    assert_eq!(rows(&engine), [false, false, true]);
    let line = sentence(&mut engine, &session).unwrap_or_default();
    assert!(line.contains(&*library.to_string_lossy()), "{line}");
}

/// A provider of 3.0 that exports the functions of 2.40 only. Its table is made
/// at run time, so the file tells nothing.
#[test]
fn hidden_functions_of_3_0_are_owed() {
    let dir = tempfile::tempdir().unwrap();
    let library = full_provider(
        dir.path(),
        "0x2802",
        "unsigned long C_GetInterface(void) { return 5; }\n\
         unsigned long C_GetInterfaceList(void) { return 5; }",
        "at run time",
    );
    let mut process = LazyLoader::spawn(dir.path(), &library);
    process.send(b'L');
    process.wait_for(b"P11SCOPE_LAZY loaded\n");
    let pid = process.pid();
    let mut io = ScriptedMemberStops::default();
    stopped_at(&mut io, pid, &library, 1);
    let mut engine = member_stop_engine();
    let mut session = attaching_session();
    for now in [10, 20, 30] {
        engine.service_member_stops(&mut io, &mut session, Some(now));
    }
    assert!(!engine.member_stops_held());
    engine.shutdown_file_learning();
    assert_eq!(
        rows(&engine),
        [false, false, true],
        "C_LoginUser and others can be missing"
    );
}

/// `run` without the stops: a scan of a process that stays has hooked the
/// table before the file is staged.
#[test]
fn a_library_that_a_scan_hooked_is_not_late() {
    let files = HalfLoadable::new(Symbols::None);
    let mut engine = scanned(&files);
    assert_eq!(hooks(&engine, &files).len(), 68);
    let file = std::fs::File::open(&files.provider).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let candidate = crate::fanotify::LearnedCandidate {
        loader_exe: None,
        run_learned: true,
        proving_retained: true,
        ..learned_candidate(file, stamp, &files.provider)
    };
    assert!(engine.learn.queue_candidate(candidate).is_none());
    let mut session = attaching_session();
    for _ in 0..2 {
        engine.service_learned_files_inner(8);
        engine.go_on_with_file_tables_for(std::time::Duration::ZERO);
        engine.apply_learned_staging(&mut session);
    }
    for _ in 0..3 {
        engine.go_on_with_file_tables_for(std::time::Duration::from_secs(60));
    }
    engine.shutdown_file_learning();
    assert_eq!(
        rows(&engine),
        [false; 3],
        "its table was hooked by the scan before"
    );
}

/// Another file that is searched too holds up no stopped program.
#[test]
fn the_file_that_a_stopped_program_waits_for_comes_first() {
    let big = HalfLoadable::with_many_pointers().stretched(1 << 27);
    let small = HalfLoadable::new(Symbols::None);
    let mut engine = member_stop_engine();
    report(&mut engine, &[&big]);
    for _ in 0..200 {
        if engine.learn.files_searched() == 1 {
            break;
        }
        engine.service_learned_files_inner(8);
    }
    assert_eq!(engine.learn.files_searched(), 1);
    let big = engine.inputs.prearm_input.as_ref().unwrap().inputs[0].key;
    let mut session = attaching_session();
    let process = small.start();
    let mut io = ScriptedMemberStops::default();
    stopped_at(&mut io, process.pid(), &small.provider, 1);
    engine.owned_run.pause_owned_batch = true;
    engine.service_member_stops(&mut io, &mut session, Some(10));
    let searched = engine.learn.files_searched();
    assert!(searched > 1);
    // Enough for the whole of either file.
    engine.go_on_with_file_tables_for(std::time::Duration::from_secs(600));
    assert_eq!(engine.learn.files_searched(), searched - 1);
    assert!(engine.learn.is_searched(big), "its turn comes later");
}

/// The watch of the run tree finds the library first, while the program is
/// stopped already and nobody has taken its row.
#[test]
fn a_library_that_the_watch_queued_first_is_not_late() {
    let files = HalfLoadable::with_the_list_last(Symbols::None);
    let process = files.start();
    let pid = process.pid();
    let mut io = ScriptedMemberStops::default();
    stopped_at(&mut io, pid, &files.provider, 1);
    let mut engine = member_stop_engine();
    let mut session = attaching_session();
    let file = std::fs::File::open(&files.provider).unwrap();
    let path = files.provider.to_string_lossy();
    engine.stage_learned_file(&file, None, &path, None, None, None, false);
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(engine.member_stops_held());
    for _ in 0..40 {
        engine.go_on_with_file_tables_for(std::time::Duration::ZERO);
        engine.service_member_stops(&mut io, &mut session, Some(20));
    }
    assert_eq!(hooks(&engine, &files).len(), 68);
    assert!(!engine.member_stops_held());
    assert_eq!(engine.member_stop_stats_for_test().attached_resumes, 1);
    engine.shutdown_file_learning();
    assert_eq!(
        rows(&engine),
        [false, true, false],
        "the program waited for every hook, only its table is unproven"
    );
}
