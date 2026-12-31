//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Listed files that are written over, or read in turns, during a capture.

use super::*;

fn look_and_batch(engine: &mut Engine, session: &mut ScriptedSession) {
    let _ = engine.publish.pinned().check_unchanged();
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    engine
        .apply_discovery_batch_with(session, Vec::new(), 0, true, false, &mut *collect, None)
        .expect("a batch over listed files");
}

fn active_places(engine: &Engine) -> BTreeSet<u64> {
    let plan = engine.publish.plan();
    plan.slots
        .iter()
        .filter(|slot| plan.is_active(slot.index))
        .map(|slot| slot.file_offset)
        .collect()
}

fn hooked_names(engine: &Engine) -> BTreeSet<String> {
    let plan = engine.publish.plan();
    plan.slots
        .iter()
        .filter(|slot| plan.is_active(slot.index))
        .flat_map(|slot| slot.names.clone())
        .collect()
}

/// A listed file that is written over is hooked again once its new bytes
/// hold still; the time without hooks stays in the report.
#[test]
fn a_listed_file_that_is_written_over_is_hooked_again() {
    let dir = tempfile::tempdir().unwrap();
    let listed = dir.path().join("listed.so");
    std::fs::copy(tabled_library(dir.path()), &listed).unwrap();
    let other = cell_provider(dir.path(), "other.so", &["-DEXPORT_GFL"]);
    let new_bytes = std::fs::read(other).unwrap();
    let mut engine = module_only_capture(std::slice::from_ref(&listed));
    let old = active_places(&engine);
    assert!(!old.is_empty());
    let mut session = ScriptedSession::with_records([], 0);
    look_and_batch(&mut engine, &mut session);
    std::fs::write(&listed, new_bytes).unwrap();
    let start = std::time::Instant::now();
    while !hooked_names(&engine).contains("C_WaitForSlotEvent") {
        assert!(
            start.elapsed() < std::time::Duration::from_secs(20),
            "{:?} {:#?}",
            hooked_names(&engine),
            engine.publish.counters.object_skips
        );
        look_and_batch(&mut engine, &mut session);
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let reasons: Vec<&str> = (engine.publish.counters.object_skips.iter())
        .map(|skip| skip.reason.as_str())
        .collect();
    assert!(reasons.contains(&crate::report_reasons::REWRITTEN_FILE_REASON));
    assert!(
        !reasons.contains(&crate::report_reasons::REWRITTEN_FILE_LEFT_REASON),
        "{reasons:?}"
    );
}

/// New bytes that are no library get no hooks, and the report keeps saying
/// that the file's calls are not counted.
#[test]
fn a_listed_file_that_turns_unreadable_keeps_its_row() {
    let dir = tempfile::tempdir().unwrap();
    let listed = dir.path().join("listed.so");
    std::fs::copy(tabled_library(dir.path()), &listed).unwrap();
    let mut engine = module_only_capture(std::slice::from_ref(&listed));
    let mut session = ScriptedSession::with_records([], 0);
    look_and_batch(&mut engine, &mut session);
    std::fs::write(&listed, b"no library").unwrap();
    for _ in 0..20 {
        look_and_batch(&mut engine, &mut session);
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(active_places(&engine), BTreeSet::new());
    assert!(
        (engine.publish.counters.object_skips.iter())
            .any(|skip| skip.reason == crate::report_reasons::REWRITTEN_FILE_LEFT_REASON)
    );
}

/// The read at the start has nothing hooked yet, however many turns it takes,
/// so nothing is read late.
#[test]
fn a_read_at_the_start_that_takes_turns_is_not_late() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("large.c");
    std::fs::write(
        &source,
        "long f(void) { return 1; }\n\
         struct version { unsigned char major, minor; };\n\
         struct table { struct version version; void *entry[68]; };\n\
         static struct table T = { {2, 40}, { (void*)f, (void*)f, (void*)f } };\n\
         long filler[1 << 20] = { 1 };\n\
         long C_GetFunctionList(void *p) { *(void**)p = (void*)&T; return 0; }\n",
    )
    .unwrap();
    let so = dir.path().join("large.so");
    let built = Command::new("cc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&source)
        .status()
        .expect("run cc");
    assert!(built.success());
    crate::discovery::engine::learn::turn_time::set(std::time::Duration::ZERO);
    let engine = module_only_capture(std::slice::from_ref(&so));
    let read = engine
        .learn
        .run_modules()
        .iter()
        .any(|module| module.is_read_from_file());
    assert!(read, "the table in the file");
    assert_eq!(engine.publish.never_hooked().files().count(), 0);
}

/// Two builds of one provider, the listed file of them, and a capture of it.
struct Rewrites {
    listed: PathBuf,
    builds: [Vec<u8>; 2],
    written: usize,
}

impl Rewrites {
    fn of(dir: &std::path::Path, file: &str) -> Self {
        let first = std::fs::read(cell_provider(dir, "first.so", &["-DEXPORT_GFL"])).unwrap();
        let second = std::fs::read(cell_provider(
            dir,
            "second.so",
            &["-DEXPORT_GFL", "-DEXPORT_GI"],
        ))
        .unwrap();
        let listed = dir.join(file);
        std::fs::write(&listed, &first).unwrap();
        Self {
            listed,
            builds: [first, second],
            written: 0,
        }
    }

    fn write_over(&mut self) {
        self.written += 1;
        std::fs::write(&self.listed, &self.builds[self.written % 2]).unwrap();
    }

    fn key(&self, engine: &Engine) -> ObjectKey {
        let mut inputs = engine.inputs.named_inputs().iter();
        let input = inputs.find(|input| std::path::Path::new(&input.path) == self.listed);
        input.expect("the listed file is pinned").key
    }

    fn is_hooked(&self, engine: &Engine) -> bool {
        let plan = engine.publish.plan();
        let ours: Vec<_> = (plan.modules.iter())
            .filter(|module| std::path::Path::new(&module.path) == self.listed)
            .map(|module| module.id)
            .collect();
        !engine.unhooked_staged_files().contains(&self.listed)
            && plan.slots.iter().any(|slot| {
                plan.is_active(slot.index) && slot.module_ids.iter().any(|id| ours.contains(id))
            })
    }
}

#[track_caller]
fn batches_until(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    done: impl Fn(&Engine) -> bool,
) {
    let (start, at) = (std::time::Instant::now(), std::panic::Location::caller());
    while !done(engine) {
        assert!(
            start.elapsed() < std::time::Duration::from_secs(30),
            "AT {at} unhooked {:?} modules {:?} slots {:?} due {} rej {:?} {:#?}",
            engine.unhooked_staged_files(),
            engine
                .publish
                .plan()
                .modules
                .iter()
                .map(|m| (m.id, &m.path))
                .collect::<Vec<_>>(),
            engine
                .publish
                .plan()
                .slots
                .iter()
                .filter(|s| engine.publish.plan().is_active(s.index))
                .map(|s| (s.index, s.module_ids.clone()))
                .collect::<Vec<_>>(),
            engine.rewritten_files.is_empty_for_test(),
            engine.retire.rejected_keys(),
            engine.publish.counters.object_skips
        );
        look_and_batch(engine, session);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

fn says_left(engine: &Engine) -> bool {
    (engine.publish.counters.object_skips.iter())
        .any(|skip| skip.reason == crate::report_reasons::REWRITTEN_FILE_LEFT_REASON)
}

/// How long the file waits from now before it is read again.
fn wait_of(engine: &Engine, key: ObjectKey) -> std::time::Duration {
    let due = engine.rewritten_files.next_reading(key).unwrap_or(0);
    let now = crate::attach::monotonic_ns().unwrap();
    std::time::Duration::from_nanos(due.saturating_sub(now))
}

/// Writes over the file and runs until it is hooked again, as the `nth` of the
/// changes that came close together.
#[track_caller]
fn write_over_and_hook_again(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    file: &mut Rewrites,
    nth: u32,
) {
    let key = file.key(engine);
    file.write_over();
    batches_until(engine, session, |engine| {
        engine.rewritten_files.readings(key) == nth && file.is_hooked(engine) && !says_left(engine)
    });
}

/// A file that is written again and again waits longer, also with
/// `--module-only`; one that held still for a while starts over.
#[test]
fn a_listed_file_that_is_written_over_again_and_again_waits_longer() {
    let dir = tempfile::tempdir().unwrap();
    let mut file = Rewrites::of(dir.path(), "listed.so");
    let mut engine = module_only_capture(std::slice::from_ref(&file.listed));
    let key = file.key(&engine);
    let mut session = ScriptedSession::with_records([], 0);
    look_and_batch(&mut engine, &mut session);
    write_over_and_hook_again(&mut engine, &mut session, &mut file, 1);
    write_over_and_hook_again(&mut engine, &mut session, &mut file, 2);
    file.write_over();
    batches_until(&mut engine, &mut session, says_left);
    let third = wait_of(&engine, key);
    assert!(third > std::time::Duration::from_millis(500), "{third:?}");
    assert!(!file.is_hooked(&engine));
    assert!(says_left(&engine));
    batches_until(&mut engine, &mut session, |engine| {
        file.is_hooked(engine) && !says_left(engine)
    });
    engine.rewritten_files.age_for_test(key);
    write_over_and_hook_again(&mut engine, &mut session, &mut file, 1);
}

/// The row that says a rewritten file's calls are not counted stays while any
/// of them has no hooks, released or still waiting.
#[test]
fn the_row_of_rewritten_files_stays_until_all_are_hooked_again() {
    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let mut often = Rewrites::of(dirs[0].path(), "often.so");
    let mut once = Rewrites::of(dirs[1].path(), "once.so");
    let mut engine = module_only_capture(&[often.listed.clone(), once.listed.clone()]);
    let mut session = ScriptedSession::with_records([], 0);
    look_and_batch(&mut engine, &mut session);
    write_over_and_hook_again(&mut engine, &mut session, &mut often, 1);
    write_over_and_hook_again(&mut engine, &mut session, &mut often, 2);
    // Both at once: the one written often now waits a second.
    often.write_over();
    once.write_over();
    let key = once.key(&engine);
    batches_until(&mut engine, &mut session, |engine| {
        engine.rewritten_files.readings(key) == 1 && once.is_hooked(engine)
    });
    look_and_batch(&mut engine, &mut session);
    assert!(!often.is_hooked(&engine));
    assert!(says_left(&engine), "the other one has no hooks");
    batches_until(&mut engine, &mut session, |engine| {
        often.is_hooked(engine) && !says_left(engine)
    });
    // And again after the row went away.
    write_over_and_hook_again(&mut engine, &mut session, &mut once, 2);
}
