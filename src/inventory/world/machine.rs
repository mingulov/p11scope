//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The machine of the made-up world: the processes of its programs as the
//! kernel has them, what it counts and records of them, and its clock. It goes
//! on only while p11scope asks.

use crate::clock::posed;
use crate::discovery::caller_registry::{ExeIdentity, ProcessSource};
use crate::process::Life;
use crate::process::leader_exit::{LeaderExitObservation, LeaderExitReadBudget};
use p11scope_ebpf_common::inventory_callers::entry::{
    CallerEntryIo, PairInsertError, record_caller_use_with,
};
use p11scope_ebpf_common::inventory_callers::{
    CallerObjectKey, CallerObjectUse, ENDPOINT_OBJECT_COMMITTED_PHYSICAL, EndpointObject,
};
use p11scope_ebpf_common::{
    DISCOVERY_KIND_EXEC, DISCOVERY_KIND_LEADER_EXIT, DiscoveryRecord, ImageIdentity,
    classify_exec_task,
};
use p11scope_made_up_world::programs::{Change, Programs};
use p11scope_made_up_world::said::{Calls, Facts, Name, Ran};
use p11scope_made_up_world::{Event, LIBS, Lib, Moment, Who};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

/// More endpoints than the made-up libraries have functions.
pub(crate) const ENDPOINTS: u32 = 64;
/// No process of the machine that runs the test has such a number.
const FIRST_PID: u32 = 5_000_001;
/// The file of the first program.
const FIRST_FILE: u64 = 1000;
const TICK_NS: u64 = 10_000_000;
/// Passes in which nothing happens any more, before the capture ends.
const QUIET_PASSES: u32 = 3;
/// Whole passes that p11scope has for a program that runs and calls no more.
const ENOUGH_PASSES: u32 = 2;
/// A moment that did not come by then is not waited for: the rest of one pass
/// and a whole one.
const PATIENCE: u32 = 2;

/// One program in one process as the kernel knows it: from one start of a
/// program to the next.
#[derive(Debug, Clone, Default)]
struct Run {
    /// Which program of the world it is.
    image: usize,
    pid: u32,
    start_time: u64,
    exec_id: u64,
    ticket: Option<u64>,
    calls: [Vec<Calls>; LIBS as usize],
    seen: [bool; LIBS as usize],
    /// Passes published while it ran, after a look had shown the library in it
    /// and after its last call.
    passes_since: [u32; LIBS as usize],
    looked_after: [bool; LIBS as usize],
    /// The version of each library this run loaded, while it maps it.
    version: [Option<u32>; LIBS as usize],
    /// The start of this program is not recorded yet, and so many looks have
    /// seen it.
    unrecorded: bool,
    seen_unrecorded: bool,
    /// p11scope read the counters or ended a pass while it was seen and not
    /// recorded.
    counted_unrecorded: bool,
}

struct Row {
    value: CallerObjectUse,
    /// The count p11scope has read.
    read: u64,
    run: usize,
    lib: usize,
}

#[derive(Default)]
struct Machine {
    course: VecDeque<Event>,
    waited: u32,
    quiet: u32,
    stopped: bool,
    programs: Programs,
    runs: Vec<Run>,
    /// The run of each program of the world.
    run_of_image: Vec<usize>,
    room: Option<usize>,
    missed: BTreeSet<Who>,
    cut_short: BTreeSet<Who>,
    /// The libraries the next look refuses.
    refused: BTreeSet<usize>,
    /// The file of each library, as the course changes it.
    files: [LibFile; LIBS as usize],
    tickets: u64,
    /// How many times something has called.
    calls_made: u32,
    records_on: bool,
    records: VecDeque<DiscoveryRecord>,
    lost: u64,
    lose_next: bool,
    late: bool,
    /// The object of each hooked endpoint, and an endpoint of each library
    /// version.
    objects: BTreeMap<u32, u32>,
    hooked: BTreeMap<(u8, u32), u32>,
    rows: BTreeMap<(u64, u64, u32), Row>,
}

/// What a look finds of one process.
pub(super) struct Sight {
    pub pid: u32,
    /// What it was when the look at it began, and when that was.
    pub start_time: u64,
    pub exe: ExeIdentity,
    pub began_ns: u64,
    pub found: Found,
}

pub(super) enum Found {
    /// The libraries it maps. `complete_ns` is when the look ended, if it saw
    /// all of one and the same program. `refused` names the mapped libraries
    /// the look refused: their users lose the proof for this pass.
    Maps {
        mapped: [bool; LIBS as usize],
        complete_ns: Option<u64>,
        refused: [bool; LIBS as usize],
        /// The version each mapped library was loaded as.
        version: [Option<u32>; LIBS as usize],
    },
    NotReached,
    Ended,
}

impl Sight {
    pub(super) fn maps(&self, lib: usize) -> bool {
        matches!(self.found, Found::Maps { mapped, .. } if mapped[lib])
    }

    /// The version the look found the library loaded as, if it mapped it.
    pub(super) fn version(&self, lib: usize) -> Option<u32> {
        match &self.found {
            Found::Maps {
                mapped, version, ..
            } if mapped[lib] => version[lib],
            _ => None,
        }
    }
}

#[derive(Clone)]
pub(crate) struct World(Rc<RefCell<Machine>>, Arc<Files>);

/// The library files of the made-up world: real files in a folder of their
/// own. The machine changes them as the course says; the adapter pins them.
/// Each library keeps every version it ever had under its own name.
#[derive(Debug)]
pub(super) struct Files {
    folder: tempfile::TempDir,
}

impl Files {
    pub(super) fn new(initial: &[Vec<u8>]) -> Self {
        let folder = tempfile::tempdir().expect("a folder for the libraries");
        for (lib, bytes) in initial.iter().enumerate() {
            let lib = Lib(u8::try_from(lib).expect("a library"));
            let path = folder.path().join(file_name(lib));
            std::fs::write(&path, bytes).expect("the first version");
        }
        Self { folder }
    }

    pub(super) fn path(&self, lib: usize) -> PathBuf {
        let lib = Lib(u8::try_from(lib).expect("a library"));
        self.folder.path().join(file_name(lib))
    }

    /// Where the replaced-away `version` of `lib` is kept.
    pub(super) fn old_path(&self, lib: usize, version: u32) -> PathBuf {
        let mut path = self.path(lib).into_os_string();
        path.push(format!(".old.{version}"));
        PathBuf::from(path)
    }

    /// The second name of `lib`.
    pub(super) fn alias_path(&self, lib: usize) -> PathBuf {
        let mut path = self.path(lib).into_os_string();
        path.push(".alias");
        PathBuf::from(path)
    }

    /// Where a replacement waits before it moves over the path.
    fn staging_path(&self, lib: usize) -> PathBuf {
        let mut path = self.path(lib).into_os_string();
        path.push(".new");
        PathBuf::from(path)
    }

    pub(super) fn touch(&self, path: &PathBuf) {
        let file = std::fs::File::options()
            .write(true)
            .open(path)
            .expect("the touched file is there");
        file.set_modified(std::time::SystemTime::now())
            .expect("the touch lands");
    }

    pub(super) fn link(&self, from: &PathBuf, to: &PathBuf) {
        std::fs::hard_link(from, to).expect("the link lands");
    }

    pub(super) fn write_bytes(&self, path: &PathBuf, bytes: &[u8]) {
        std::fs::write(path, bytes).expect("the bytes land");
    }

    pub(super) fn move_over(&self, from: &PathBuf, to: &PathBuf) {
        std::fs::rename(from, to).expect("the new file lands");
    }

    pub(super) fn unlink(&self, path: &PathBuf) {
        std::fs::remove_file(path).expect("the name goes");
    }
}

/// The maps view the R69 scene reports a file under before its copy-up.
const VIEW_A_MINOR: u64 = 102;
const VIEW_A_MOUNT: u64 = 11;
/// The view after the copy-up: the same file, another device number.
const VIEW_B_MINOR: u64 = 104;
const VIEW_B_MOUNT: u64 = 12;

/// One version of a library file.
#[derive(Debug, Clone)]
struct Version {
    /// Its bytes. A version that was written over in place keeps none: its
    /// bytes are gone, and whoever maps the file maps what is live now.
    bytes: Vec<u8>,
    kept: bool,
}

/// The file of one library, as the course changes it.
#[derive(Debug, Clone, Default)]
pub(super) struct LibFile {
    /// Every version, oldest first.
    versions: Vec<Version>,
    /// The maps view the file is reported under, if it is on an overlay.
    view: Option<(u64, u64)>,
    /// A second name (hard link) exists beside the first.
    alias: bool,
    /// The version the second name holds.
    alias_version: Option<u32>,
    /// The first name is gone; the file lives under the second.
    first_gone: bool,
}

impl LibFile {
    fn initial(lib: u8) -> Self {
        Self {
            versions: vec![Version {
                bytes: format!("lib{lib}-v1").into_bytes(),
                kept: true,
            }],
            view: None,
            alias: false,
            alias_version: None,
            first_gone: false,
        }
    }

    /// The version that new programs load.
    pub(super) fn current(&self) -> u32 {
        u32::try_from(self.versions.len()).expect("a few versions")
    }

    pub(super) fn bytes(&self, version: u32) -> &[u8] {
        let at = usize::try_from(version - 1).expect("a version");
        &self.versions[at].bytes
    }

    /// Whether the version is still pinned as itself. A version that was
    /// written over is gone; whoever loaded it maps what is live now.
    fn kept(&self, version: u32) -> bool {
        let at = usize::try_from(version - 1).expect("a version");
        version == self.current() || self.versions[at].kept
    }

    pub(super) fn view(&self) -> Option<(u64, u64)> {
        self.view
    }

    pub(super) fn overlay(&self) -> bool {
        self.view.is_some()
    }

    pub(super) fn first_gone(&self) -> bool {
        self.first_gone
    }

    pub(super) fn alias_version(&self) -> Option<u32> {
        self.alias_version
    }
}

fn now_ns() -> u64 {
    crate::clock::monotonic_ns().expect("the clock is posed")
}

impl World {
    pub(super) fn new(course: &[Event]) -> Self {
        let room = course.iter().find_map(|event| match event {
            Event::Room(programs) => Some(*programs),
            _ => None,
        });
        let mut machine = Machine {
            course: course.iter().copied().collect(),
            room,
            ..Machine::default()
        };
        for (lib, file) in machine.files.iter_mut().enumerate() {
            let id = u8::try_from(lib).expect("a library");
            *file = LibFile::initial(id);
        }
        let initial: Vec<Vec<u8>> = machine
            .files
            .iter()
            .map(|file| file.versions[0].bytes.clone())
            .collect();
        let files = Arc::new(Files::new(&initial));
        Self(Rc::new(RefCell::new(machine)), files)
    }

    /// The library files of this world.
    pub(super) fn files(&self) -> &Arc<Files> {
        &self.1
    }

    /// p11scope does something: what happens before it happens now.
    pub(crate) fn asks<T>(&self, moment: Moment, answer: impl FnOnce() -> T) -> T {
        self.go_on();
        let answer = answer();
        self.done(moment);
        answer
    }

    fn done(&self, moment: Moment) {
        let mut machine = self.0.borrow_mut();
        if machine.course.front() == Some(&Event::P11scope(moment)) {
            machine.course.pop_front();
            machine.waited = 0;
        }
    }

    fn go_on(&self) {
        loop {
            let event = {
                let mut machine = self.0.borrow_mut();
                match machine.course.front().copied() {
                    Some(event) if !matches!(event, Event::P11scope(_)) => {
                        machine.course.pop_front();
                        posed::advance(Duration::from_millis(1));
                        machine.happens(event);
                        Some(event)
                    }
                    _ => None,
                }
            };
            let Some(event) = event else {
                break;
            };
            self.materialize(event);
        }
    }

    /// What a file-change event does to the real library files, in course
    /// order. The machine already holds the new state; this lands it.
    fn materialize(&self, event: Event) {
        let lib = match event {
            Event::Touched(lib)
            | Event::Linked(lib)
            | Event::Replaced(lib)
            | Event::Rewritten(lib)
            | Event::LosesFirstName(lib) => usize::from(lib.0),
            _ => return,
        };
        let machine = self.0.borrow();
        let file = &machine.files[lib];
        let current = file.current();
        let at = self.1.path(lib);
        let alias = self.1.alias_path(lib);
        let here = if file.first_gone() {
            alias.clone()
        } else {
            at.clone()
        };
        match event {
            Event::Touched(_) => self.1.touch(&here),
            Event::Linked(_) => {
                if !alias.exists() {
                    self.1.link(&here, &alias);
                }
            }
            Event::Replaced(_) => {
                let away = current - 1;
                // The old bytes are where the names left them: the plain path
                // is gone when the first name went before the replace.
                let from = if at.exists() { &at } else { &alias };
                self.1.link(from, &self.1.old_path(lib, away));
                let bytes = file.bytes(current).to_vec();
                let fresh = self.1.staging_path(lib);
                self.1.write_bytes(&fresh, &bytes);
                self.1.move_over(&fresh, &at);
            }
            Event::Rewritten(_) => {
                let bytes = file.bytes(current).to_vec();
                self.1.write_bytes(&here, &bytes);
            }
            Event::LosesFirstName(_) => {
                if at.exists() {
                    if !alias.exists() {
                        self.1.link(&at, &alias);
                    }
                    self.1.unlink(&at);
                }
            }
            _ => unreachable!("file events only"),
        }
    }

    pub(super) fn stopped(&self) -> bool {
        self.0.borrow().stopped
    }

    pub(super) fn published(&self) {
        self.asks(Moment::Published, || ());
        let mut machine = self.0.borrow_mut();
        for run in machine.live_runs() {
            let run = &mut machine.runs[run];
            for lib in 0..LIBS as usize {
                run.passes_since[lib] += u32::from(run.seen[lib]);
            }
            run.counted_unrecorded |= run.unrecorded && run.seen_unrecorded;
        }
        if machine.course.is_empty() {
            machine.quiet += 1;
            machine.stopped |= machine.quiet > QUIET_PASSES;
            return;
        }
        machine.waited += 1;
        if machine.waited >= PATIENCE {
            machine.waited = 0;
            machine.course.pop_front();
        }
    }

    /// The process list, and what a look at each of them finds.
    pub(super) fn look(&self) -> Vec<Sight> {
        let listed: Vec<Who> = self.0.borrow().programs.live().keys().copied().collect();
        let sights = listed.into_iter().filter_map(|who| self.look_at(who));
        let sights = sights.collect();
        let mut machine = self.0.borrow_mut();
        machine.missed.clear();
        machine.cut_short.clear();
        machine.refused.clear();
        sights
    }

    fn look_at(&self, who: Who) -> Option<Sight> {
        let began_ns = now_ns();
        let before = self.0.borrow().run_for(who)?;
        let mut found = self.asks(Moment::LookedAtOne, || {
            self.0.borrow_mut().finds(who, before)
        });
        if let Found::Maps { complete_ns, .. } = &mut found {
            *complete_ns = complete_ns.map(|_| now_ns());
        }
        let machine = self.0.borrow();
        let run = &machine.runs[before];
        Some(Sight {
            pid: run.pid,
            start_time: run.start_time,
            exe: machine.exe(run),
            began_ns,
            found,
        })
    }

    /// The file of a library, as the course has changed it.
    pub(super) fn lib_file(&self, lib: usize) -> LibFile {
        self.0.borrow().files[lib].clone()
    }

    /// The version the pins open for `loaded`: itself while it is kept, the
    /// live one once its bytes were written over. Against the live state: a
    /// change may land between the maps and the pins of one pass.
    pub(super) fn pinned_version(&self, lib: usize, loaded: u32) -> u32 {
        self.0.borrow().pinned_version(lib, loaded)
    }

    /// How many programs p11scope has room for, where the course says it.
    pub(super) fn room(&self) -> Option<usize> {
        self.0.borrow().room
    }

    /// Whether the next records come late; they do so once.
    pub(crate) fn late(&self) -> bool {
        std::mem::take(&mut self.0.borrow_mut().late)
    }

    pub(super) fn live_pids(&self) -> Vec<u32> {
        let machine = self.0.borrow();
        let runs = machine.live_runs().into_iter();
        runs.map(|run| machine.runs[run].pid).collect()
    }

    /// What each program did, and what of it could be known.
    pub(super) fn ran(&self) -> Vec<Ran> {
        let machine = self.0.borrow();
        let running = machine.live_runs();
        let each = machine.runs.iter().enumerate();
        let ran = each.map(|(at, run)| {
            let image = &machine.programs.images[run.image];
            let rows = |lib| {
                let of = machine.rows.values();
                let of = of.filter(move |row| (row.run, row.lib) == (at, lib));
                of.map(|row| row.read).sum::<u64>()
            };
            Ran {
                name: Some(Name {
                    process: run.pid,
                    started: run.start_time,
                    program: image.program,
                }),
                path: path_of(image.program),
                calls: run.calls.clone(),
                read: std::array::from_fn(rows),
                known: run.passes_since.map(|passes| passes >= ENOUGH_PASSES),
                ended: !running.contains(&at),
                replaced: machine.replaced(at),
                looked_after: run.looked_after,
                recorded_late: run.counted_unrecorded,
                number_reused: machine.runs[..at]
                    .iter()
                    .chain(&machine.runs[at + 1..])
                    .any(|one| one.pid == run.pid && one.start_time != run.start_time),
                facts: std::array::from_fn(|lib| Facts::of(image, lib)),
            }
        });
        ran.collect()
    }
}

/// The kernel side of the capture.
impl World {
    pub(crate) fn record_starts_and_ends(&self) {
        self.0.borrow_mut().records_on = true;
    }

    pub(crate) fn hook(&self, endpoint: u32, object: u32, path: &str) {
        let mut machine = self.0.borrow_mut();
        machine.objects.insert(endpoint, object);
        let key = machine.hooked_as(path);
        machine.hooked.entry(key).or_insert(endpoint);
    }

    /// Nothing is counted and recorded any more; what was, can still be read.
    ///
    /// Taking the hooks off takes time: what happens up to the next thing
    /// p11scope does happens with the hooks still there.
    pub(crate) fn unhook(&self) {
        self.go_on();
        let mut machine = self.0.borrow_mut();
        machine.hooked = Default::default();
        machine.records_on = false;
    }

    pub(crate) fn take_record(&self) -> Option<DiscoveryRecord> {
        self.0.borrow_mut().records.pop_front()
    }

    pub(crate) fn lost_records(&self) -> u64 {
        self.0.borrow().lost
    }

    pub(crate) fn next_row(&self, after: Option<&CallerObjectKey>) -> Option<CallerObjectKey> {
        use std::ops::Bound::{Excluded, Unbounded};
        let from = after.map_or(Unbounded, |key| Excluded(place(key)));
        let machine = self.0.borrow();
        let (place, _) = machine.rows.range((from, Unbounded)).next()?;
        Some(CallerObjectKey {
            image: ImageIdentity {
                task_cookie: place.0,
                exec_id: place.1,
            },
            object_id: place.2,
            reserved: 0,
        })
    }

    pub(crate) fn row(&self, key: &CallerObjectKey) -> Option<CallerObjectUse> {
        self.asks(Moment::ReadOneCounter, || {
            let mut machine = self.0.borrow_mut();
            for run in machine.live_runs() {
                let run = &mut machine.runs[run];
                run.counted_unrecorded |= run.unrecorded && run.seen_unrecorded;
            }
            let row = machine.rows.get_mut(&place(key))?;
            row.read = row.value.entry_count;
            Some(row.value)
        })
    }

    /// Whether the process that `pin` names has ended.
    pub(crate) fn ended(&self, pin: &(u32, u64)) -> bool {
        self.go_on();
        self.0
            .borrow()
            .run_of(pin.0)
            .is_none_or(|run| run.start_time != pin.1)
    }

    pub(crate) fn ticket(&self, pid: u32) -> Option<u64> {
        self.go_on();
        self.0.borrow().run_of(pid)?.ticket
    }
}

fn place(key: &CallerObjectKey) -> (u64, u64, u32) {
    (key.image.task_cookie, key.image.exec_id, key.object_id)
}

pub(super) fn file_name(lib: Lib) -> String {
    format!("{lib}.so")
}

impl Machine {
    fn run_for(&self, who: Who) -> Option<usize> {
        Some(self.run_of_image[self.programs.image_of(who)?])
    }

    fn live_runs(&self) -> Vec<usize> {
        let images = self.programs.live().values();
        images.map(|image| self.run_of_image[*image]).collect()
    }

    /// Whether the process of the run `at` went on as another program.
    fn replaced(&self, at: usize) -> bool {
        let run = &self.runs[at];
        self.runs[at + 1..]
            .iter()
            .any(|one| one.pid == run.pid && one.start_time == run.start_time)
    }

    fn run_of(&self, pid: u32) -> Option<&Run> {
        self.live_run_of(pid).map(|run| &self.runs[run])
    }

    fn live_run_of(&self, pid: u32) -> Option<usize> {
        let who = Who(u8::try_from(pid.checked_sub(FIRST_PID)?).ok()?);
        self.run_for(who)
    }

    fn exe(&self, run: &Run) -> ExeIdentity {
        let program = self.programs.images[run.image].program;
        ExeIdentity {
            dev: 1,
            ino: FIRST_FILE + program,
            mtime_secs: 10,
            mtime_nanos: 0,
            path: Some(path_of(program)),
        }
    }

    /// What a look at `who` finds that began when it was `before`.
    fn finds(&mut self, who: Who, before: usize) -> Found {
        if self.missed.contains(&who) {
            return Found::NotReached;
        }
        let same_process = |now: &&usize| {
            let (now, before) = (&self.runs[**now], &self.runs[before]);
            now.start_time == before.start_time
        };
        let Some(now) = self.run_for(who).as_ref().filter(same_process).copied() else {
            return Found::Ended;
        };
        let mapped = self.programs.images[self.runs[now].image].mapped;
        let run = &mut self.runs[now];
        // A refused file takes the proof from the programs that use it, the
        // way `DoubtedPrograms::withdraw_scans` does; the mappings stay shown.
        let refused = std::array::from_fn(|lib| mapped[lib] && self.refused.contains(&lib));
        let complete = now == before && !self.cut_short.contains(&who) && !refused.contains(&true);
        for lib in 0..LIBS as usize {
            run.seen[lib] |= mapped[lib] && now == before;
            run.looked_after[lib] |= mapped[lib] && now == before;
        }
        let mut version = self.runs[now].version;
        for (lib, version) in version.iter_mut().enumerate() {
            *version = version.map(|loaded| self.pinned_version(lib, loaded));
        }
        Found::Maps {
            mapped,
            complete_ns: complete.then_some(0),
            refused,
            version,
        }
    }

    fn happens(&mut self, event: Event) {
        match event {
            Event::Missed(who) => {
                self.missed.insert(who);
            }
            Event::CutShort(who) => {
                self.cut_short.insert(who);
            }
            Event::Refuses(lib) => {
                self.refused.insert(usize::from(lib.0));
            }
            Event::Touched(_) => {}
            Event::Linked(lib) => {
                let file = &mut self.files[usize::from(lib.0)];
                if !file.alias {
                    file.alias_version = Some(file.current());
                    file.alias = true;
                }
            }
            Event::Replaced(lib) => {
                let lib = usize::from(lib.0);
                let file = &mut self.files[lib];
                let next = file.current() + 1;
                file.versions.push(Version {
                    bytes: format!("lib{lib}-v{next}").into_bytes(),
                    kept: true,
                });
                file.first_gone = false;
            }
            Event::Rewritten(lib) => {
                let lib = usize::from(lib.0);
                let file = &mut self.files[lib];
                let away = usize::try_from(file.current() - 1).expect("a version");
                file.versions[away].kept = false;
                let next = file.current() + 1;
                file.versions.push(Version {
                    bytes: format!("lib{lib}-v{next}").into_bytes(),
                    kept: true,
                });
            }
            Event::LosesFirstName(lib) => {
                let file = &mut self.files[usize::from(lib.0)];
                if !file.alias {
                    file.alias_version = Some(file.current());
                    file.alias = true;
                }
                file.first_gone = true;
            }
            Event::OnOverlay(lib) => {
                let file = &mut self.files[usize::from(lib.0)];
                if file.view.is_none() {
                    file.view = Some((VIEW_A_MINOR, VIEW_A_MOUNT));
                }
            }
            Event::SecondDevice(lib) => {
                let file = &mut self.files[usize::from(lib.0)];
                file.view = Some((VIEW_B_MINOR, VIEW_B_MOUNT));
            }
            Event::Loads(who, lib) => {
                self.loaded(who, lib, true);
                let change = self.programs.happens(event);
                assert!(matches!(change, Change::Nothing));
            }
            Event::Unloads(who, lib) => {
                self.loaded(who, lib, false);
                let change = self.programs.happens(event);
                assert!(matches!(change, Change::Nothing));
            }
            Event::Lost => self.lose_next = true,
            Event::Late => self.late = true,
            Event::GoesBy(ms) => posed::advance(Duration::from_millis(ms)),
            Event::Stop => self.stopped = true,
            Event::Room(_) | Event::P11scope(_) => {}
            // Everything else is something a program does.
            _ => match self.programs.happens(event) {
                Change::Nothing => {}
                // A process that starts a program is one start of it: what it
                // was before is no run of the program.
                Change::Started(image) => {
                    let who = self.programs.images[image].who;
                    self.new_process(who, image, 1);
                    self.announces(self.runs.len() - 1);
                }
                Change::Forked { parent, child } => {
                    let who = self.programs.images[child].who;
                    let parent_run = self.run_of_image[parent];
                    let exec_id = self.runs[parent_run].exec_id;
                    let version = self.runs[parent_run].version;
                    self.new_process(who, child, exec_id);
                    self.runs.last_mut().expect("just made").version = version;
                }
                Change::Replaced { old, new } => {
                    self.runs_a_program(self.run_of_image[old], new);
                    self.announces(self.runs.len() - 1);
                }
                Change::Loading { old, new } => {
                    self.runs_a_program(self.run_of_image[old], new);
                    self.runs.last_mut().expect("just made").unrecorded = true;
                }
                Change::Announced(image) => {
                    let run = self.run_of_image[image];
                    self.runs[run].unrecorded = false;
                    self.announces(run);
                }
                Change::Ended(image) => {
                    let run = self.runs[self.run_of_image[image]].clone();
                    self.record(DISCOVERY_KIND_LEADER_EXIT, &run);
                }
                Change::Called { image, lib, times } => {
                    self.calls(self.run_of_image[image], lib, times);
                }
            },
        }
    }

    fn new_process(&mut self, who: Who, image: usize, exec_id: u64) {
        // Two processes with one number never start in the same clock tick.
        posed::advance(Duration::from_nanos(TICK_NS));
        self.runs.push(Run {
            image,
            pid: FIRST_PID + u32::from(who.0),
            start_time: now_ns() / TICK_NS,
            exec_id,
            ..Run::default()
        });
        self.run_is(image, self.runs.len() - 1);
    }

    fn run_is(&mut self, image: usize, run: usize) {
        self.run_of_image.resize(self.programs.images.len(), 0);
        self.run_of_image[image] = run;
    }

    /// The process of the run `before` runs a program from its beginning.
    fn runs_a_program(&mut self, before: usize, image: usize) {
        let before = &self.runs[before];
        let new = Run {
            image,
            pid: before.pid,
            start_time: before.start_time,
            exec_id: before.exec_id + 1,
            ticket: before.ticket,
            ..Run::default()
        };
        self.runs.push(new);
        self.run_is(image, self.runs.len() - 1);
    }

    /// The record that says that the process of `run` runs a new program.
    fn announces(&mut self, run: usize) {
        if self.records_on {
            self.ticket_of(run);
        }
        self.record(DISCOVERY_KIND_EXEC, &self.runs[run].clone());
    }

    /// The number the kernel side gives a process when it first meets it.
    fn ticket_of(&mut self, run: usize) -> u64 {
        let tickets = &mut self.tickets;
        *self.runs[run].ticket.get_or_insert_with(|| {
            *tickets += 1;
            *tickets
        })
    }

    fn record(&mut self, kind: u8, run: &Run) {
        if !self.records_on {
            return;
        }
        if std::mem::take(&mut self.lose_next) {
            self.lost += 1;
            return;
        }
        // SAFETY: `DiscoveryRecord` holds only integers; all zeroes is a value.
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = kind;
        record.hook_ts_ns = now_ns();
        record.pid_tgid = u64::from(run.pid) << 32 | u64::from(run.pid);
        if kind == DISCOVERY_KIND_EXEC {
            record.case_id = classify_exec_task(u64::from(run.pid), record.pid_tgid, 1);
            record.binding_id = run.ticket.unwrap_or(0);
            let exe = self.exe(run);
            (record.pointers[0], record.pointers[1]) = (exe.dev, exe.ino);
        }
        self.records.push_back(record);
    }

    /// The program of `run` calls into a library it has loaded.
    ///
    /// EACH START COUNTS: the kernel side counts a call when it begins, as
    /// `inventory` hooks it today. A call that never returns counts too. A
    /// counter of start and end, without inner calls, changes this.
    ///
    /// Whatever the course says of their number, the calls that are made here
    /// together count as a power of two of their own, so that a number in the
    /// report shows which calls it holds. Only the first goes through the
    /// kernel side; the others are added to its row.
    /// The version a loaded one is pinned as: itself while it is kept, the
    /// live one once its bytes were written over.
    fn pinned_version(&self, lib: usize, loaded: u32) -> u32 {
        let file = &self.files[lib];
        if file.kept(loaded) {
            loaded
        } else {
            file.current()
        }
    }

    /// The run loads the current version, or unloads what it had.
    fn loaded(&mut self, who: Who, lib: Lib, mapped: bool) {
        let Some(image) = self.programs.image_of(who) else {
            return;
        };
        let run = self.run_of_image[image];
        let lib = usize::from(lib.0);
        self.runs[run].version[lib] = mapped.then(|| self.files[lib].current());
    }

    /// Which library version a hooked path is: a replaced-away version by
    /// its suffix, the second name by what it holds, the path by what is
    /// current.
    fn hooked_as(&self, path: &str) -> (u8, u32) {
        for lib in 0..LIBS {
            let name = file_name(Lib(lib));
            let Some(rest) = path.rsplit('/').next().unwrap().strip_prefix(name.as_str()) else {
                continue;
            };
            if rest.is_empty() {
                return (lib, self.files[usize::from(lib)].current());
            }
            if let Some(version) = rest.strip_prefix(".old.") {
                return (lib, version.parse().expect("a version"));
            }
            if rest == ".alias" {
                let version = self.files[usize::from(lib)].alias_version();
                return (lib, version.expect("a linked version"));
            }
        }
        panic!("a library of this world: {path}");
    }

    fn calls(&mut self, run: usize, lib: usize, _: u64) {
        self.calls_made += 1;
        let times = 1u64 << self.calls_made.min(62);
        let id = u8::try_from(lib).expect("a library");
        let hook = self.runs[run].version[lib]
            .map(|loaded| self.pinned_version(lib, loaded))
            .and_then(|version| self.hooked.get(&(id, version)).copied());
        self.runs[run].passes_since[lib] = 0;
        self.runs[run].looked_after[lib] = false;
        self.runs[run].calls[lib].push(Calls {
            at_ns: now_ns(),
            times,
            counted: hook.is_some(),
        });
        let Some(endpoint) = hook else {
            return;
        };
        let pid = self.runs[run].pid;
        let entry = &mut Entry {
            machine: self,
            run,
            lib,
            counted_in: None,
        };
        record_caller_use_with(entry, endpoint, ENDPOINTS, pid).expect("the kernel counts it");
        if let Some(row) = entry.counted_in {
            let row = self.rows.get_mut(&row).expect("it was counted");
            row.value.entry_count += times - 1;
        }
    }
}

pub(super) fn path_of(program: u64) -> String {
    format!("/world/program-{program}")
}

/// The program that a file is of.
pub(super) fn program_of(exe: &ExeIdentity) -> u64 {
    exe.ino - FIRST_FILE
}

/// One call as the kernel side sees it.
struct Entry<'a> {
    machine: &'a mut Machine,
    run: usize,
    lib: usize,
    /// The row the call was counted in.
    counted_in: Option<(u64, u64, u32)>,
}

impl CallerEntryIo for Entry<'_> {
    type Row = (u64, u64, u32);

    fn endpoint_object(&mut self, endpoint: u32) -> Option<EndpointObject> {
        let object_id = *self.machine.objects.get(&endpoint)?;
        Some(EndpointObject {
            object_id,
            class: ENDPOINT_OBJECT_COMMITTED_PHYSICAL,
        })
    }

    fn mark_usage(&mut self, _: u32) -> bool {
        true
    }

    fn current_identity(&mut self) -> Option<ImageIdentity> {
        Some(ImageIdentity {
            task_cookie: self.machine.ticket_of(self.run),
            exec_id: self.machine.runs[self.run].exec_id,
        })
    }

    fn lookup(&mut self, key: &CallerObjectKey) -> Option<(Self::Row, CallerObjectUse)> {
        let row = self.machine.rows.get(&place(key))?;
        Some((place(key), row.value))
    }

    fn insert_noexist(
        &mut self,
        key: &CallerObjectKey,
        value: &CallerObjectUse,
    ) -> Result<(), PairInsertError> {
        let row = Row {
            value: *value,
            read: 0,
            run: self.run,
            lib: self.lib,
        };
        self.machine.rows.insert(place(key), row);
        self.counted_in = Some(place(key));
        Ok(())
    }

    fn now_ns(&mut self) -> u64 {
        now_ns()
    }

    fn count_entry(&mut self, row: Self::Row) {
        self.counted_in = Some(row);
        let row = self.machine.rows.get_mut(&row).expect("it was looked up");
        row.value.entry_count += 1;
    }
}

/// What `/proc` and a pidfd tell. A pin is the number and the start time.
impl ProcessSource for World {
    type Pin = (u32, u64);

    fn open(&mut self, pid: u32) -> Result<Self::Pin, String> {
        self.asks(Moment::Opened, || {
            let machine = self.0.borrow();
            let run = machine.run_of(pid).ok_or("no such process")?;
            Ok((pid, run.start_time))
        })
    }

    fn life(&self, pin: &Self::Pin) -> Life {
        Life::for_test(!self.ended(pin))
    }

    fn start_time(&self, pid: u32) -> Option<u64> {
        self.go_on();
        Some(self.0.borrow().run_of(pid)?.start_time)
    }

    fn exe_identity(&self, pid: u32) -> Option<ExeIdentity> {
        self.go_on();
        let mut machine = self.0.borrow_mut();
        if let Some(run) = machine.live_run_of(pid) {
            let run = &mut machine.runs[run];
            run.seen_unrecorded |= run.unrecorded;
        }
        machine.run_of(pid).map(|run| machine.exe(run))
    }

    fn exe_maps_identity(&self, pid: u32) -> Option<ExeIdentity> {
        self.exe_identity(pid)
    }

    fn gone(&self, pid: u32) -> bool {
        self.start_time(pid).is_none()
    }

    fn proven_exited(&self, pid: u32) -> bool {
        self.gone(pid)
    }

    fn leader_proven_live(&self, _: u32, pin: &Self::Pin) -> bool {
        !self.ended(pin)
    }

    fn leader_exit_observation(
        &self,
        pin: &Self::Pin,
        _: &mut LeaderExitReadBudget,
    ) -> LeaderExitObservation {
        if self.ended(pin) {
            LeaderExitObservation::GroupExited
        } else {
            LeaderExitObservation::Unresolved
        }
    }
}
