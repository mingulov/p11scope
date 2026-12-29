//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The machine of the made-up world: its programs, what the kernel counts and
//! records of them, and its clock. It goes on only while p11scope asks.

use super::course::{Event, LIBS, Lib, Who};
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
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;
use std::time::Duration;

/// What p11scope can have done when the next event happens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Moment {
    Looked,
    LookedAtOne,
    Opened,
    Hooked,
    ReadRecords,
    ReadOneCounter,
    ReadCounters,
    Published,
}

/// More endpoints than the made-up libraries have functions.
pub(crate) const ENDPOINTS: u32 = 64;
/// No process of the machine that runs the test has such a number.
const FIRST_PID: u32 = 5_000_001;
/// The file of the first program.
const FIRST_FILE: u64 = 1000;
const TICK_NS: u64 = 10_000_000;
/// Passes in which nothing happens any more, before the capture ends.
const QUIET_PASSES: u32 = 3;
/// A moment that did not come by then is not waited for: the rest of one pass
/// and a whole one.
const PATIENCE: u32 = 2;

/// Calls of one program into one library, all at one instant.
#[derive(Debug, Clone, Copy)]
pub(super) struct Calls {
    pub at_ns: u64,
    pub times: u64,
    /// Whether the hooks were set, so that the kernel counted them.
    pub counted: bool,
}

/// One program in one process, from its start until its end or until the
/// process becomes another one.
#[derive(Debug, Clone, Default)]
pub(super) struct Run {
    pub pid: u32,
    pub start_time: u64,
    pub program: u64,
    exec_id: u64,
    ticket: Option<u64>,
    mapped: [bool; LIBS as usize],
    pub calls: [Vec<Calls>; LIBS as usize],
    seen: [bool; LIBS as usize],
    /// Passes published while it ran, after a look had shown the library in it
    /// and after its last call.
    pub passes_since: [u32; LIBS as usize],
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
    runs: Vec<Run>,
    /// The programs that run now.
    live: BTreeMap<Who, usize>,
    programs: u64,
    room: Option<usize>,
    missed: BTreeSet<Who>,
    cut_short: BTreeSet<Who>,
    tickets: u64,
    records_on: bool,
    records: VecDeque<DiscoveryRecord>,
    lost: u64,
    lose_next: bool,
    late: bool,
    /// The object of each hooked endpoint, and an endpoint of each library.
    objects: BTreeMap<u32, u32>,
    hooked: [Option<u32>; LIBS as usize],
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
    /// all of one and the same program.
    Maps {
        mapped: [bool; LIBS as usize],
        complete_ns: Option<u64>,
    },
    NotReached,
    Ended,
}

impl Sight {
    pub(super) fn maps(&self, lib: usize) -> bool {
        matches!(self.found, Found::Maps { mapped, .. } if mapped[lib])
    }
}

/// The calls that p11scope has read from one row of the kernel.
#[derive(Debug, Clone, Copy)]
pub(super) struct ReadCount {
    pub run: usize,
    pub lib: usize,
    pub calls: u64,
}

#[derive(Clone)]
pub(crate) struct World(Rc<RefCell<Machine>>);

fn now_ns() -> u64 {
    crate::clock::monotonic_ns().expect("the clock is posed")
}

impl World {
    pub(super) fn new(course: &[Event]) -> Self {
        let room = course.iter().find_map(|event| match event {
            Event::Room(programs) => Some(*programs),
            _ => None,
        });
        Self(Rc::new(RefCell::new(Machine {
            course: course.iter().copied().collect(),
            room,
            ..Machine::default()
        })))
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
        let mut machine = self.0.borrow_mut();
        while let Some(event) = machine.course.front().copied()
            && !matches!(event, Event::P11scope(_))
        {
            machine.course.pop_front();
            posed::advance(Duration::from_millis(1));
            machine.happens(event);
        }
    }

    pub(super) fn stopped(&self) -> bool {
        self.0.borrow().stopped
    }

    pub(super) fn published(&self) {
        self.asks(Moment::Published, || ());
        let mut machine = self.0.borrow_mut();
        let live: Vec<usize> = machine.live.values().copied().collect();
        for run in live {
            let run = &mut machine.runs[run];
            for lib in 0..LIBS as usize {
                run.passes_since[lib] += u32::from(run.seen[lib]);
            }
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
        let listed: Vec<Who> = self.0.borrow().live.keys().copied().collect();
        let sights = listed.into_iter().filter_map(|who| self.look_at(who));
        let sights = sights.collect();
        let mut machine = self.0.borrow_mut();
        machine.missed.clear();
        machine.cut_short.clear();
        sights
    }

    fn look_at(&self, who: Who) -> Option<Sight> {
        let began_ns = now_ns();
        let before = self.0.borrow().live.get(&who).copied()?;
        let mut found = self.asks(Moment::LookedAtOne, || {
            self.0.borrow_mut().finds(who, before)
        });
        if let Found::Maps { complete_ns, .. } = &mut found {
            *complete_ns = complete_ns.map(|_| now_ns());
        }
        let run = &self.0.borrow().runs[before];
        Some(Sight {
            pid: run.pid,
            start_time: run.start_time,
            exe: exe(run),
            began_ns,
            found,
        })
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
        let runs = machine.live.values().map(|run| machine.runs[*run].pid);
        runs.collect()
    }

    pub(super) fn runs(&self) -> Vec<Run> {
        self.0.borrow().runs.clone()
    }

    pub(super) fn read_counts(&self) -> Vec<ReadCount> {
        let machine = self.0.borrow();
        let rows = machine.rows.values().map(|row| ReadCount {
            run: row.run,
            lib: row.lib,
            calls: row.read,
        });
        rows.collect()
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
        let lib = (0..LIBS).find(|lib| path.ends_with(&file_name(Lib(*lib))));
        let lib = lib.expect("a library of this world");
        machine.hooked[usize::from(lib)].get_or_insert(endpoint);
    }

    /// Nothing is counted and recorded any more; what was, can still be read.
    pub(crate) fn unhook(&self) {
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
    fn run_of(&self, pid: u32) -> Option<&Run> {
        let who = Who(u8::try_from(pid.checked_sub(FIRST_PID)?).ok()?);
        self.live.get(&who).map(|run| &self.runs[*run])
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
        let Some(now) = self.live.get(&who).filter(same_process).copied() else {
            return Found::Ended;
        };
        let run = &mut self.runs[now];
        let complete = now == before && !self.cut_short.contains(&who);
        for lib in 0..LIBS as usize {
            run.seen[lib] |= run.mapped[lib] && now == before;
        }
        Found::Maps {
            mapped: run.mapped,
            complete_ns: complete.then_some(0),
        }
    }

    fn happens(&mut self, event: Event) {
        match event {
            Event::Starts(who) if !self.live.contains_key(&who) => {
                self.programs += 1;
                let program = self.programs;
                self.new_process(
                    who,
                    Run {
                        program,
                        ..Run::default()
                    },
                );
                self.runs_a_program(who, program);
            }
            Event::Forks(who, child) if !self.live.contains_key(&child) => {
                let Some(run) = self.live.get(&who) else {
                    return;
                };
                let parent = &self.runs[*run];
                let run = Run {
                    program: parent.program,
                    exec_id: parent.exec_id,
                    mapped: parent.mapped,
                    ..Run::default()
                };
                self.new_process(child, run);
            }
            Event::Becomes(who) if self.live.contains_key(&who) => {
                self.programs += 1;
                self.runs_a_program(who, self.programs);
            }
            Event::StartsAnew(who) => {
                if let Some(run) = self.live.get(&who) {
                    self.runs_a_program(who, self.runs[*run].program);
                }
            }
            Event::Ends(who) => {
                if let Some(run) = self.live.remove(&who) {
                    self.record(DISCOVERY_KIND_LEADER_EXIT, &self.runs[run].clone());
                }
            }
            Event::Loads(who, lib) => self.maps(who, lib, true),
            Event::Unloads(who, lib) => self.maps(who, lib, false),
            Event::Calls(who, lib, times) => self.calls(who, usize::from(lib.0), times),
            Event::Missed(who) => {
                self.missed.insert(who);
            }
            Event::CutShort(who) => {
                self.cut_short.insert(who);
            }
            Event::Lost => self.lose_next = true,
            Event::Late => self.late = true,
            Event::GoesBy(ms) => posed::advance(Duration::from_millis(ms)),
            Event::Stop => self.stopped = true,
            Event::Starts(_) | Event::Forks(..) | Event::Becomes(_) => {}
            Event::Room(_) | Event::P11scope(_) => {}
        }
    }

    fn maps(&mut self, who: Who, lib: Lib, mapped: bool) {
        if let Some(run) = self.live.get(&who) {
            self.runs[*run].mapped[usize::from(lib.0)] = mapped;
        }
    }

    fn new_process(&mut self, who: Who, run: Run) {
        // Two processes with one number never start in the same clock tick.
        posed::advance(Duration::from_nanos(TICK_NS));
        self.runs.push(Run {
            pid: FIRST_PID + u32::from(who.0),
            start_time: now_ns() / TICK_NS,
            ..run
        });
        self.live.insert(who, self.runs.len() - 1);
    }

    /// The process of `who` runs a program from its beginning.
    fn runs_a_program(&mut self, who: Who, program: u64) {
        let Some(run) = self.live.get_mut(&who) else {
            return;
        };
        let before = &self.runs[*run];
        let new = Run {
            pid: before.pid,
            start_time: before.start_time,
            program,
            exec_id: before.exec_id + 1,
            ticket: before.ticket,
            ..Run::default()
        };
        self.runs.push(new);
        *run = self.runs.len() - 1;
        let run = *run;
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
            let exe = exe(run);
            (record.pointers[0], record.pointers[1]) = (exe.dev, exe.ino);
        }
        self.records.push_back(record);
    }

    fn calls(&mut self, who: Who, lib: usize, times: u64) {
        let Some(run) = self.live.get(&who).copied() else {
            return;
        };
        if !self.runs[run].mapped[lib] {
            return;
        }
        let hook = self.hooked[lib];
        self.runs[run].passes_since[lib] = 0;
        self.runs[run].calls[lib].push(Calls {
            at_ns: now_ns(),
            times,
            counted: hook.is_some(),
        });
        let Some(endpoint) = hook else {
            return;
        };
        let pid = self.runs[run].pid;
        for _ in 0..times {
            let entry = &mut Entry {
                machine: self,
                run,
                lib,
            };
            record_caller_use_with(entry, endpoint, ENDPOINTS, pid).expect("the kernel counts it");
        }
    }
}

fn exe(run: &Run) -> ExeIdentity {
    ExeIdentity {
        dev: 1,
        ino: FIRST_FILE + run.program,
        mtime_secs: 10,
        mtime_nanos: 0,
        path: Some(path_of(run.program)),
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
        Ok(())
    }

    fn now_ns(&mut self) -> u64 {
        now_ns()
    }

    fn count_entry(&mut self, row: Self::Row) {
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
        self.0.borrow().run_of(pid).map(exe)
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
