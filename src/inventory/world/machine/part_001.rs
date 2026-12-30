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
