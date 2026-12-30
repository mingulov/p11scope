//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
use super::file_read_tables::{full_provider, stopped_at};
use super::*;
use crate::discovery::engine::member_stop::tests::let_the_layer_below_have;
use crate::discovery::identity::kernel_key::{KernelFile, ask, let_kernel_name_files};
use crate::discovery::identity::test_fixture::{mark_pre_copy_up, real_scan_pin};
use p11scope_ebpf_common::MemberFileKey;
use scopekit_identity::file::opened::fake::let_folder_be_an_overlay;
use std::cell::Cell;
use std::rc::Rc;

/// The report shows a changed copy with these words behind its path. A library
/// that is really named so is a library as any other.
#[test]
fn a_library_named_like_a_changed_copy_is_none() {
    let dir = tempfile::tempdir().unwrap();
    let library = dir.path().join("p11 (changed copy)");
    std::fs::rename(
        full_provider(dir.path(), "0x2802", "", "exported"),
        &library,
    )
    .unwrap();
    let mut engine = member_stop_engine();
    engine.set_scope_start_ns(Some(1));
    let mut session = attaching_session();
    for at in [10, 20] {
        let mut process = LazyLoader::spawn(dir.path(), &library);
        process.send(b'L');
        process.wait_for(b"P11SCOPE_LAZY loaded\n");
        let mut io = ScriptedMemberStops::default();
        stopped_at(&mut io, process.pid(), &library, at - 1);
        engine.service_member_stops(&mut io, &mut session, Some(at));
        let staged = engine.inputs.prearm_input.as_ref().unwrap();
        assert_eq!(staged.pins.pinned().count(), 1, "one file, one object");
        assert_eq!(staged.inputs.len(), 1);
        assert_eq!(staged.inputs[0].path, library.to_string_lossy());
    }
}

const EXT4: u64 = 0xef53;
/// The library before the touch and its copy, as the kernel has them below the
/// overlay.
const BEFORE: MemberFileKey = MemberFileKey { dev: 0x43, ino: 53 };
const COPY: MemberFileKey = MemberFileKey { dev: 0x43, ino: 61 };

/// The library in the layer below the overlay.
fn below(library: &Path) -> PathBuf {
    library.with_extension("below")
}

fn change_the_time(library: &Path) {
    let_the_change_time_move();
    let mode = std::fs::metadata(library).unwrap().permissions();
    std::fs::set_permissions(library, mode).unwrap();
}

/// A library in a container. `stat` shows one file before and after the touch;
/// the kernel says which one was opened.
struct InAContainer {
    dir: tempfile::TempDir,
    library: PathBuf,
    touched: Rc<Cell<bool>>,
    /// The touch comes after so many answers about the library.
    touch_after: Rc<Cell<Option<u32>>>,
    /// So many answers after the touch are about files opened before it.
    opened_before: Rc<Cell<u32>>,
    /// The file that lies in the layer below.
    file_below: Rc<Cell<MemberFileKey>>,
    /// The time of the pass is over with the next question to the kernel.
    ends_with_question: Rc<Cell<bool>>,
    _kernel: Box<dyn std::any::Any>,
    engine: Engine,
    session: ScriptedSession,
    io: ScriptedMemberStops,
    programs: Vec<LazyLoader>,
}

impl InAContainer {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let library = full_provider(dir.path(), "0x2802", "", "exported");
        let_folder_be_an_overlay(dir.path());
        let touched = Rc::new(Cell::new(false));
        let touch_after = Rc::new(Cell::new(None::<u32>));
        let (now, path) = (touched.clone(), library.clone());
        let answers = touch_after.clone();
        let opened_before = Rc::new(Cell::new(0));
        let late = opened_before.clone();
        let file_below = Rc::new(Cell::new(BEFORE));
        let in_layer = file_below.clone();
        let ends_with_question = Rc::new(Cell::new(false));
        let ends = ends_with_question.clone();
        let kernel = let_kernel_name_files(move |file| {
            let opened = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()));
            let is_below = opened.as_ref().is_ok_and(|it| *it == below(&path));
            if is_below {
                return Some(KernelFile::new(in_layer.get(), EXT4));
            }
            if ends.take() {
                crate::clock::sleep(std::time::Duration::from_secs(60));
                return None;
            }
            let is_library = opened.is_ok_and(|opened| opened == path);
            if is_library && let Some(left) = answers.get() {
                if left == 0 {
                    change_the_time(&path);
                    now.set(true);
                }
                answers.set(left.checked_sub(1));
            }
            let is_late = is_library && now.get() && late.get() > 0;
            late.set(late.get() - u32::from(is_late));
            let key = match is_library {
                true if now.get() && !is_late => COPY,
                true => BEFORE,
                false => {
                    let meta = file.metadata().unwrap();
                    MemberFileKey {
                        dev: meta.dev(),
                        ino: meta.ino(),
                    }
                }
            };
            Some(KernelFile::new(key, EXT4))
        });
        let mut engine = member_stop_engine();
        engine.set_scope_start_ns(Some(1));
        Self {
            dir,
            library,
            touched,
            touch_after,
            opened_before,
            file_below,
            ends_with_question,
            _kernel: Box::new(kernel),
            engine,
            session: attaching_session(),
            io: ScriptedMemberStops::default(),
            programs: Vec::new(),
        }
    }

    /// The storage of the containers can be reached from here.
    fn have_the_layer_below(&self) -> impl Drop + use<> {
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                let_the_layer_below_have(None);
            }
        }
        std::fs::copy(&self.library, below(&self.library)).unwrap();
        let_the_layer_below_have(Some(below(&self.library)));
        Guard
    }

    /// The container changes the time of the library.
    fn touch(&self) {
        change_the_time(&self.library);
        self.touched.set(true);
    }

    /// Another program loads the library and is stopped there.
    fn load(&mut self, at: u64) -> u32 {
        // Each program is its own file: a new one must not replace an older one.
        let own = self.dir.path().join(self.programs.len().to_string());
        std::fs::create_dir(&own).unwrap();
        let mut program = LazyLoader::spawn(&own, &self.library);
        program.send(b'L');
        program.wait_for(b"P11SCOPE_LAZY loaded\n");
        let pid = program.pid();
        self.programs.push(program);
        stop_member_for_test(pid);
        let shown = member_exec_key_for_test(pid, &self.library);
        self.engine.member_stops.overlay_devs = Some(BTreeSet::from([shown.dev]));
        let key = if self.touched.get() { COPY } else { BEFORE };
        let mut row = member_stop_row(pid, &self.library, key);
        row.hook_ts_ns = at;
        self.io.rows.insert(pid, row);
        pid
    }

    fn pass(&mut self, at: u64) {
        self.engine
            .service_member_stops(&mut self.io, &mut self.session, Some(at));
    }

    /// A scan of a program that has the library opens its path.
    fn a_scan_brings_what_is_there(&mut self) {
        let file = std::fs::File::open(&self.library).unwrap();
        let path = self.library.to_string_lossy().into_owned();
        let _ = self
            .engine
            .stage_learned_file(&file, ask(&file), &path, None, None, None, false);
        self.engine.service_learned_files();
        self.engine.apply_learned_staging(&mut self.session);
    }

    /// The paths under which the library is staged, in the order of the staging.
    fn staged(&self) -> Vec<String> {
        let staged = self.engine.inputs.prearm_input.as_ref().unwrap();
        staged.inputs.iter().map(|it| it.path.clone()).collect()
    }

    /// The file into which the hooks of the first staged library go.
    fn opened_for_hooks(&self) -> PathBuf {
        let staged = self.engine.inputs.prearm_input.as_ref().unwrap();
        let input = &staged.inputs[0];
        let id = staged.pins.id_for_prearm(input.key, &input.path).unwrap();
        std::fs::read_link(staged.pins.hook_file(id).unwrap().path()).unwrap()
    }

    /// Both files have hooks, and nobody was let go without them.
    fn assert_both_are_hooked(&self) {
        let path = self.library.to_string_lossy();
        assert_eq!(
            self.staged(),
            [path.to_string(), format!("{path} (changed copy)")]
        );
        let plan = &self.engine.publish.plan;
        let active = plan.slots.iter().filter(|slot| plan.is_active(slot.index));
        let hooked: BTreeSet<_> = active.map(|slot| slot.object).collect();
        assert_eq!(hooked.len(), 2);
        let pins = self.engine.publish.pinned();
        let is_copy: Vec<_> = hooked.iter().map(|id| pins.is_changed_copy(*id)).collect();
        assert_eq!(is_copy, [false, true], "the report tells the two apart");
        assert!(!self.engine.member_stops_held());
        let stats = self.engine.member_stop_stats_for_test();
        assert_eq!(self.engine.member_stop_coverage().1, 0, "{stats:?}");
    }
}

/// The touch comes while the first program is still being looked at: what a scan
/// finds for it is the copy. The next program is stopped there.
#[test]
fn a_copy_that_a_scan_brought_is_hooked_for_the_program_that_is_stopped_at_it() {
    let mut lab = InAContainer::new();
    lab.load(1);
    lab.pass(2);
    assert_eq!(lab.staged().len(), 1);
    lab.touch();
    lab.a_scan_brings_what_is_there();
    lab.load(10);
    lab.pass(11);
    lab.pass(12);
    lab.assert_both_are_hooked();
}

/// Many programs start together in one container. Their stops are all about one
/// file, which waits once in the queue of 32 files.
#[test]
fn many_programs_that_stop_at_one_copy_do_not_fill_the_queue() {
    let mut lab = InAContainer::new();
    lab.load(1);
    lab.pass(2);
    lab.touch();
    for at in 10..50 {
        lab.load(at);
    }
    lab.pass(60);
    lab.pass(61);
    lab.assert_both_are_hooked();
    assert_eq!(lab.engine.learn.learned_cap_skipped, 0);
    assert!(
        lab.programs
            .iter()
            .all(|it| member_resumed_for_test(it.pid()))
    );
}

/// The first program's library waits for its hooks when the container touches it.
/// A hook goes in by the path, so only the copy can get one from now on. The
/// report says that calls to the file from before can be missing.
#[test]
fn a_file_that_was_changed_before_its_hooks_is_named_and_the_copy_is_hooked() {
    let mut lab = InAContainer::new();
    let file = std::fs::File::open(&lab.library).unwrap();
    let before = ask(&file);
    assert_eq!(before.map(|it| it.key()), Some(BEFORE));
    lab.touch();
    let path = lab.library.to_string_lossy().into_owned();
    let _ = lab
        .engine
        .stage_learned_file(&file, before, &path, None, None, None, false);
    lab.engine.service_learned_files();
    lab.engine.apply_learned_staging(&mut lab.session);
    assert_eq!(lab.staged(), [path]);
    let staged = lab.engine.inputs.prearm_input.as_ref().unwrap();
    let kernel = lab
        .engine
        .inputs
        .kernel_file(staged.inputs[0].key, &staged.inputs[0].path);
    assert_eq!(kernel.map(|it| it.key()), Some(COPY));
    let first_use = crate::report_reasons::LEARNED_FIRST_RUN_REASON;
    let rows = &lab.engine.publish.counters.object_skips;
    assert!(rows.iter().any(|row| row.reason == first_use), "{rows:?}");
}

/// The hook is there but has no answer for a file: nothing is guessed.
#[test]
fn a_file_that_the_kernel_does_not_name_is_not_hooked_and_the_report_says_so() {
    let mut lab = InAContainer::new();
    let _silent = let_kernel_name_files(|_| None);
    lab.a_scan_brings_what_is_there();
    assert!(lab.engine.inputs.prearm_input.is_none());
    let unnamed = crate::report_reasons::LEARNED_UNNAMED_FILE_REASON;
    let rows = &lab.engine.publish.counters.object_skips;
    assert!(rows.iter().any(|row| row.reason == unnamed), "{rows:?}");
}

/// The touch comes between the look at the stopped program and the staging, and
/// the storage of the container cannot be reached from here. Nothing can hook the
/// old file then, so its program does not wait, and the report says it.
#[test]
fn a_program_whose_file_nobody_can_open_any_more_goes_on_at_once() {
    let mut lab = InAContainer::new();
    lab.touch_after.set(Some(1));
    lab.load(1);
    lab.pass(2);
    lab.pass(3);
    assert!(lab.touched.get());
    assert!(!lab.engine.member_stops_held());
    assert!(files_the_first_use_row(&lab.engine));
    assert_eq!(lab.engine.member_stop_stats_for_test().refused_resumes, 1);
}

/// The touch can come at any moment while the first program is stopped: before
/// its library is opened, or before the hooks go in. Every path leads to the copy
/// then, but the old file is still in the layer below. It gets its hooks there,
/// and the report names it by the path of the program.
#[test]
fn the_file_from_before_is_hooked_in_the_layer_below() {
    for answers in [0, 1] {
        let mut lab = InAContainer::new();
        let _below = lab.have_the_layer_below();
        lab.touch_after.set(Some(answers));
        lab.load(1);
        lab.pass(2);
        lab.pass(3);
        assert!(lab.touched.get());
        assert!(!lab.engine.member_stops_held(), "touch after {answers}");
        let stats = lab.engine.member_stop_stats_for_test();
        assert_eq!(
            stats.attached_resumes, 1,
            "touch after {answers}: {stats:?}"
        );
        assert_eq!(stats.unproven_resumes, 0, "touch after {answers}");
        assert!(!files_the_first_use_row(&lab.engine));
        let path = lab.library.to_string_lossy().into_owned();
        assert_eq!(lab.staged(), [path]);
    }
}

/// The storage can hold another file under the path of the library. It is not
/// hooked for the old one.
#[test]
fn another_file_in_the_layer_below_is_not_taken() {
    let mut lab = InAContainer::new();
    let _below = lab.have_the_layer_below();
    lab.file_below.set(MemberFileKey { dev: 0x43, ino: 7 });
    lab.touch_after.set(Some(0));
    lab.load(1);
    lab.pass(2);
    lab.pass(3);
    // The copy is hooked, which the path leads to now.
    assert_eq!(lab.opened_for_hooks(), lab.library);
    assert!(files_the_first_use_row(&lab.engine));
}

/// The time of the pass can end while the kernel is asked about the library. That
/// is no answer, so the program waits for the next pass here too.
#[test]
fn a_pass_that_ends_with_the_question_to_the_kernel_is_not_the_last_one() {
    let _posed = crate::clock::posed::pose();
    let mut lab = InAContainer::new();
    // Long enough for a busy machine: the maps are read in real time.
    let budget = Some(std::time::Duration::from_secs(30));
    lab.engine.member_stops.member_budget = budget;
    lab.engine.member_stops.pass_budget = budget;
    let pid = lab.load(1);
    lab.ends_with_question.set(true);
    lab.pass(2);
    assert!(!lab.ends_with_question.get());
    assert!(member_still_stopped_for_test(pid));
    assert!(!files_the_first_use_row(&lab.engine));
    lab.pass(3);
    lab.pass(4);
    assert_eq!(lab.engine.member_stop_stats_for_test().attached_resumes, 1);
    assert!(!files_the_first_use_row(&lab.engine));
}

/// Its turn can come when the pass has no time left. It is not let go for that:
/// the next pass looks at it, and only the end of its hold ends the waiting.
#[test]
fn a_program_that_comes_at_the_end_of_a_pass_waits_for_the_next_one() {
    for has_time_later in [true, false] {
        let mut lab = InAContainer::new();
        lab.engine.member_stops.member_budget = Some(std::time::Duration::ZERO);
        let pid = lab.load(1);
        lab.pass(2);
        assert!(member_still_stopped_for_test(pid));
        assert!(!files_the_first_use_row(&lab.engine));
        if has_time_later {
            lab.engine.member_stops.member_budget = None;
            lab.pass(3);
            lab.pass(4);
            assert_eq!(lab.engine.member_stop_stats_for_test().attached_resumes, 1);
        } else {
            lab.pass(2 + super::member_stop::MEMBER_STOP_HOLD_NS);
        }
        assert!(member_resumed_for_test(pid));
        assert_eq!(files_the_first_use_row(&lab.engine), !has_time_later);
    }
}

/// The staging has opened the file from before when the touch comes, and reads its
/// times after that: they are those of the copy already. A hook that goes by the
/// path would be in the copy, and the calls of the stopped program lost without a
/// word.
#[test]
fn a_touch_between_the_opening_and_the_reading_of_the_times_is_noticed() {
    let mut lab = InAContainer::new();
    let _below = lab.have_the_layer_below();
    lab.touch_after.set(Some(1));
    // The question at the staging, and the one of the pin.
    lab.opened_before.set(2);
    lab.load(1);
    for at in 2..6 {
        lab.pass(at);
        lab.engine.service_learned_files();
        lab.engine.apply_learned_staging(&mut lab.session);
    }
    assert!(lab.touched.get());
    assert_eq!(lab.opened_before.get(), 0);
    assert_eq!(lab.opened_for_hooks(), below(&lab.library));
    let stats = lab.engine.member_stop_stats_for_test();
    assert_eq!(stats.attached_resumes, 1, "{stats:?}");
    assert!(!files_the_first_use_row(&lab.engine));
}

/// The library and its copy have one number and can have other bytes. What is
/// known of the table of one says nothing of the other.
#[test]
fn the_tables_of_a_library_and_of_its_copy_are_kept_apart() {
    let mut lab = InAContainer::new();
    lab.load(1);
    lab.pass(2);
    lab.touch();
    lab.load(10);
    lab.pass(11);
    lab.pass(12);
    lab.assert_both_are_hooked();
    let engine = &mut lab.engine;
    let staged = engine.inputs.prearm_input.as_ref().unwrap();
    let key = staged.inputs[0].key;
    let paths: Vec<_> = staged.inputs.iter().map(|it| it.path.clone()).collect();
    assert_eq!(engine.learn.run_modules().len(), 2, "both files were read");
    assert!(
        engine.table_of_file_is_planned(key),
        "each has its own hooks"
    );

    // A process showed the table of the one, then that of the other as well.
    let from_files = engine.publish.modules.clone();
    assert_eq!(from_files.len(), 2);
    for (shown, owed) in [(1, true), (2, false)] {
        let mut modules = from_files.clone();
        for module in &from_files[..shown] {
            let mut by_process = module.clone();
            by_process.scanned.mount_namespace.inode = 1;
            modules.push(by_process);
        }
        engine.publish.modules = modules;
        engine.learn.unread_tables.clear();
        engine.owe_table_for_test(key, (key.inode, 0));
        assert_eq!(!engine.learn.unread_tables.is_empty(), owed, "{shown}");
    }

    // The bytes of the copy are others: one function is at another place.
    let modules = &mut engine.learn.run_learned_modules;
    let copy = modules.iter_mut().find(|it| it.path == paths[1]).unwrap();
    copy.tables[0].entries[0].file_offset += 1;
    let first_of = |path: &str| -> Vec<u64> {
        let file = engine.inputs.kernel_file(key, path);
        let tables = engine
            .learn
            .tables_read_from_file(&engine.inputs, key, file);
        tables.map(|table| table.entries[0].file_offset).collect()
    };
    let [before, after] = [&paths[0], &paths[1]].map(|path| first_of(path));
    assert_eq!((before.len(), after.len()), (1, 1));
    assert_eq!(after[0], before[0] + 1);
    assert!(!engine.table_of_file_is_planned(key));
}

/// A scan knows the library, and a program loads its copy. The copy is no file
/// whose calls are counted already: the report says that its first calls are
/// missing, also where the kernel cannot be asked, as under `profile`. For the
/// library itself it says nothing, and for a copy that was scanned, too. The same
/// holds for a program that `run` started.
#[test]
fn a_copy_is_not_covered_by_the_scan_of_the_library_before_it() {
    for (is_touched, can_ask, by_run, copy_is_scanned) in [
        (true, true, false, false),
        (true, false, false, false),
        (false, true, false, false),
        (false, false, false, false),
        (true, true, true, false),
        (false, true, true, false),
        (true, true, false, true),
        (true, true, true, true),
    ] {
        let mut lab = InAContainer::new();
        if !can_ask {
            lab._kernel = Box::new(());
        }
        let bytes = std::fs::read(&lab.library).unwrap();
        let digest = <sha2::Sha256 as sha2::Digest>::digest(bytes);
        let sha256: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        let file = std::fs::File::open(&lab.library).unwrap();
        let mapping = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
        let key = ObjectKey {
            device: Device {
                major: mapping.device_major,
                minor: mapping.device_minor,
            },
            inode: mapping.inode,
        };
        let mut scanned = real_scan_pin(&lab.library, Some(key), mapping.mount_id, &sha256);
        let library = scanned.pinned().next().unwrap().id;
        let told = scanned.kernel_file(library).map(|it| it.key());
        assert_eq!(told, can_ask.then_some(BEFORE));
        if copy_is_scanned {
            // The scan of the copy proved that this one lies below it.
            mark_pre_copy_up(&mut scanned);
        }
        assert!(lab.engine.publish.pinned.absorb(scanned).is_empty());
        if is_touched {
            lab.touch();
        }
        if copy_is_scanned {
            let copy = real_scan_pin(&lab.library, Some(key), mapping.mount_id, &sha256);
            assert!(lab.engine.publish.pinned.absorb(copy).is_empty());
        }
        let file = std::fs::File::open(&lab.library).unwrap();
        let stamp = crate::fanotify::file_generation(&file).unwrap();
        let kernel = ask(&file);
        let mut candidate = learned_candidate(file, stamp, &lab.library);
        candidate.kernel = kernel;
        candidate.run_learned = by_run;
        candidate.proving_retained = by_run;
        let _drain = hand_candidate(&mut lab.engine, candidate);
        lab.engine.service_learned_files();

        let case = format!(
            "touched {is_touched}, kernel {can_ask}, run {by_run}, scanned {copy_is_scanned}"
        );
        let is_named = is_touched && !copy_is_scanned;
        assert_eq!(files_the_first_use_row(&lab.engine), is_named, "{case}");
        let staged = lab.engine.learned_staged_files_for_test();
        assert_eq!(staged, u64::from(by_run), "{case}");
        let early = lab.engine.learn.used_early().iter();
        let early: Vec<_> = early.map(|(_, file)| file.map(|it| it.key())).collect();
        let copy = can_ask.then_some(COPY);
        assert_eq!(early, Vec::from_iter(is_named.then_some(copy)), "{case}");
    }
}

/// The report names the one of the two that a program could use too early, and
/// both where nobody knows which it was. A note about who loaded one of them first
/// goes to the row of that one, or to none where that is not known. It makes no
/// third row.
#[test]
fn the_report_names_the_copy_that_was_used_before_its_hooks() {
    for (noted, named) in [
        (Some(BEFORE), [true, false]),
        (Some(COPY), [false, true]),
        (None, [true, true]),
    ] {
        let mut lab = InAContainer::new();
        lab.load(1);
        lab.pass(2);
        lab.touch();
        lab.load(10);
        lab.pass(11);
        lab.pass(12);
        lab.assert_both_are_hooked();
        let engine = &mut lab.engine;
        let key = engine.inputs.prearm_input.as_ref().unwrap().inputs[0].key;
        let last = engine.learn.noted_files.get(&key).map(|it| it.key());
        assert_eq!(last, Some(COPY), "the copy was loaded last");
        let kernel = noted.map(|file| KernelFile::new(file, EXT4));
        let note = engine.learn.learned_notes[&key].clone();
        engine.learn.note_loader(key, kernel, &note, false);
        for row in &mut engine.publish.discovery.modules {
            row.first_loaded_by = None;
        }
        engine.learn.note_used_early(key, kernel);
        let learned = engine.learn.staged_pairs();
        let seen = crate::discovery::engine::publish::SeenUse {
            begins_ns: Some(100),
            went_on: engine.learn.used_early(),
            never_hooked: engine.learn.never_hooked(),
            learned: &learned,
            programs_are_held: true,
        };
        (engine.publish).judge_early_use(&engine.prearm_watch.prearm, &seen, |_, _| Some(200));
        engine.publish_terminal_learned_records();
        let rows = &engine.publish.discovery().modules;
        let layers: Vec<_> = rows.iter().map(|row| row.layer).collect();
        assert_eq!(
            layers,
            [None, Some(crate::render::ModuleLayer::ChangedCopy)]
        );
        let early: Vec<_> = (rows.iter())
            .map(|row| row.early_use == crate::render::EarlyUse::BeforeHooks)
            .collect();
        assert_eq!(early, named, "{noted:?}");
        let loaded: Vec<_> = rows
            .iter()
            .map(|row| row.first_loaded_by.is_some())
            .collect();
        assert_eq!(loaded, named.map(|it| it && noted.is_some()), "{noted:?}");
    }
}
