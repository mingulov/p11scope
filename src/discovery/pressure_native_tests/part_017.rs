/// A program that holds one provider from its start, which gets its loader
/// hooked, loads a second one when told to, asks that one for its functions
/// when told again and calls one of them when told a third time, and both
/// once more when told. It lists every call it makes: the function's place in
/// the provider file and the times just before and just after the call.
const LATE_LOADER_C: &str = r#"
#include <dlfcn.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
typedef unsigned long (*get_list)(void **);
typedef unsigned long (*call)(void *);
static void wait_for(const char *path) { while (access(path, F_OK)) usleep(2000); }
static unsigned long long now(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return now.tv_sec * 1000000000ULL + now.tv_nsec;
}
static unsigned long file_offset(void *function) {
    unsigned long at = (unsigned long)function, start, end, offset, found = 0;
    char line[4352];
    FILE *maps = fopen("/proc/self/maps", "r");
    while (maps && fgets(line, sizeof line, maps))
        if (sscanf(line, "%lx-%lx %*s %lx", &start, &end, &offset) == 3 && start <= at && at < end)
            found = at - start + offset;
    if (maps) fclose(maps);
    return found;
}
static void made(void *function, unsigned long long before) {
    unsigned long long after = now();
    printf("MADE %lu %llu %llu\n", file_offset(function), before, after);
}
static void *list;
static int ask(get_list get) {
    for (int i = 0; i < 5; i++) {
        unsigned long long before = now();
        if (get(&list)) return 1;
        made((void *)get, before);
    }
    return 0;
}
/* C_Initialize, the first function behind the table's version. */
static int use(void) {
    call function = *(call *)((char *)list + sizeof(void *));
    for (int i = 0; i < 5; i++) {
        unsigned long long before = now();
        if (function(0)) return 1;
        made((void *)function, before);
    }
    return 0;
}
int main(int argc, char **argv) {
    if (argc != 8 || !dlopen(argv[4], RTLD_NOW)) return 2;
    puts("READY"); fflush(stdout);
    wait_for(argv[2]);
    void *handle = dlopen(argv[1], RTLD_NOW);
    get_list get = handle ? (get_list)dlsym(handle, "C_GetFunctionList") : 0;
    if (!get) return 3;
    puts("LOADED"); fflush(stdout);
    wait_for(argv[3]);
    if (ask(get)) return 4;
    puts("CALLED"); fflush(stdout);
    wait_for(argv[5]);
    if (use()) return 5;
    puts("USED"); fflush(stdout);
    wait_for(argv[6]);
    if (ask(get)) return 4;
    puts("ASKED-AGAIN"); fflush(stdout);
    wait_for(argv[7]);
    if (use()) return 5;
    puts("USED-AGAIN"); fflush(stdout);
    pause();
    return 0;
}
"#;

/// One production tick.
fn live_tick(engine: &mut Engine, session: &mut crate::attach::Session, what: &str) {
    engine
        .drain_discovery_shallow(session, false)
        .unwrap_or_else(|error| panic!("{what}: drain failed: {error:#}"));
    engine
        .service_backlog_quantum(session)
        .unwrap_or_else(|error| panic!("{what}: service failed: {error:#}"));
}

fn wait_for_line(child: &LiveChild, line: &str, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !child.has_prefix(line) {
        assert!(
            Instant::now() < deadline,
            "{what}: no {line}: {}",
            child.log_text()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// One running [`LATE_LOADER_C`] and the files that move it on.
struct LateLoader {
    child: LiveChild,
    load: PathBuf,
    call: PathBuf,
    use_table: PathBuf,
    call_again: PathBuf,
    use_again: PathBuf,
}

impl LateLoader {
    /// Starts it and waits until it holds the first provider.
    fn spawn(fixtures: &FixtureBuild, what: &str) -> Self {
        let dir = fixtures.dir.path();
        let source = dir.join("late-loader.c");
        std::fs::write(&source, LATE_LOADER_C).unwrap();
        let program = dir.join("late-loader");
        compile(&program, &["-O1"], &source);
        let [load, call, use_table, call_again, use_again] =
            ["load", "call", "use", "call-again", "use-again"].map(|name| dir.join(name));
        let log = dir.join("late-loader.log");
        let child = LiveChild {
            role: "late",
            child: Command::new(&program)
                .arg(&fixtures.late)
                .arg(&load)
                .arg(&call)
                .arg(&fixtures.early)
                .arg(&use_table)
                .arg(&call_again)
                .arg(&use_again)
                .stdin(Stdio::null())
                .stdout(std::fs::File::create(&log).unwrap())
                .die_with_parent()
                .spawn()
                .unwrap(),
            log,
        };
        wait_for_line(&child, "READY", what);
        Self {
            child,
            load,
            call,
            use_table,
            call_again,
            use_again,
        }
    }

    /// The view of the process, once its loader is hooked.
    fn hooked_view(&self, engine: &Engine) -> Option<ProcessViewId> {
        let pid = self.child.pid();
        engine
            .view_table
            .views
            .iter()
            .find(|view| {
                view.pid() == pid && !engine.loader_registry.ids_for_view(view.id()).is_empty()
            })
            .map(ProcessView::id)
    }

    fn load(&self, what: &str) {
        std::fs::write(&self.load, b"").unwrap();
        wait_for_line(&self.child, "LOADED", what);
    }

    fn call(&self, what: &str) {
        std::fs::write(&self.call, b"").unwrap();
        wait_for_line(&self.child, "CALLED", what);
    }

    fn use_table(&self, what: &str) {
        std::fs::write(&self.use_table, b"").unwrap();
        wait_for_line(&self.child, "USED", what);
    }

    fn call_again(&self, what: &str) {
        std::fs::write(&self.call_again, b"").unwrap();
        wait_for_line(&self.child, "ASKED-AGAIN", what);
    }

    fn use_again(&self, what: &str) {
        std::fs::write(&self.use_again, b"").unwrap();
        wait_for_line(&self.child, "USED-AGAIN", what);
    }

    /// The program's own list of its calls: place in the provider file, time
    /// before and time after.
    fn made(&self) -> Vec<[u64; 3]> {
        self.child
            .log_text()
            .lines()
            .filter_map(|line| line.strip_prefix("MADE "))
            .map(|line| {
                let fields: Vec<_> = line.split(' ').map(|field| field.parse().unwrap()).collect();
                fields.try_into().expect("place, before, after")
            })
            .collect()
    }

    fn end(mut self) {
        self.child.child.kill().unwrap();
        self.child.child.wait().unwrap();
    }
}

/// Calls of the process that the hooks of the second provider reported.
fn late_calls(engine: &Engine, session: &mut crate::attach::Session, pid: u32) -> usize {
    let hooks: BTreeSet<_> = engine
        .plan()
        .slots
        .iter()
        .filter(|slot| slot.object_path.ends_with("late.so"))
        .map(|slot| slot.index)
        .collect();
    let mut calls = 0;
    let drain = session.event_drain().expect("the event drain");
    let _ = drain.poll(Some(1 << 20), |event| {
        calls += usize::from(
            event.event_type == p11scope_ebpf_common::event_type::CALL
                && (event.pid_tgid >> 32) as u32 == pid
                && hooks.contains(&event.slot),
        );
        std::ops::ControlFlow::Continue(())
    });
    calls
}

/// Takes the call events that wait and counts them for each process.
fn reported_calls(session: &mut crate::attach::Session) -> BTreeMap<u32, u64> {
    let mut calls = BTreeMap::new();
    let drain = session.event_drain().expect("the event drain");
    let _ = drain.poll(None, |event| {
        if event.event_type == p11scope_ebpf_common::event_type::CALL {
            *calls.entry((event.pid_tgid >> 32) as u32).or_default() += 1;
        }
        std::ops::ControlFlow::Continue(())
    });
    calls
}

/// Planned hooks of the second provider: how many, and how many are attached.
fn late_hooks(engine: &Engine, session: &crate::attach::Session) -> (usize, usize) {
    let planned: Vec<_> = engine
        .plan()
        .slots
        .iter()
        .filter(|slot| slot.object_path.ends_with("late.so"))
        .map(|slot| slot.index)
        .collect();
    let attached = planned.iter().filter(|slot| session.has_slot_link(**slot)).count();
    (planned.len(), attached)
}

/// Judges the published report by the program's own list of `made` calls to
/// `provider`, made in rounds that no hook attach overlaps. A user can expect
/// that every call made after its function was hooked is counted, that no
/// other call is, and that every other call began in a time the report names as
/// not observed. Returns the calls counted and the calls so named.
fn assert_every_call_is_counted_or_named(
    what: &str,
    report: &serde_json::Value,
    provider: &Path,
    made: &[[u64; 3]],
) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt as _;
    let ino = std::fs::metadata(provider).unwrap().ino();
    let module = report["evidence"]["discovery"]
        .as_array()
        .expect("modules")
        .iter()
        .find(|module| module["ino"].as_u64() == Some(ino))
        .expect("the provider's row");
    let windows = module["unobserved_windows"].as_array().map_or(&[][..], |w| w);
    let points = module["first_attach_points"].as_array().expect("the hooks' times");
    let named = |at: u64| {
        windows.iter().any(|window| {
            window["start_ns"].as_u64().unwrap() <= at && at <= window["end_ns"].as_u64().unwrap()
        })
    };
    let (mut counted_total, mut named_total) = (0, 0);
    for place in made.iter().map(|call| call[0]).collect::<BTreeSet<_>>() {
        let point = points
            .iter()
            .find(|point| point["file_offset"].as_u64() == Some(place))
            .unwrap_or_else(|| panic!("{what}: no hook time for the function at {place}"));
        let began = point["began_ns"].as_u64().expect("began_ns");
        let attached = point["attached_ns"].as_u64().expect("attached_ns");
        let mut after = 0;
        for &[_, before, returned] in made.iter().filter(|call| call[0] == place) {
            if before > attached {
                after += 1;
                continue;
            }
            assert!(
                returned < began,
                "{what}: a call at {before} overlaps the hook ({began}..{attached})"
            );
            assert!(
                named(before),
                "{what}: a call at {before} is neither counted nor named: {windows:?}"
            );
            named_total += 1;
        }
        let counted: u64 = report["functions"]
            .as_array()
            .expect("functions")
            .iter()
            .filter(|row| {
                row["module"]["ino"].as_u64() == Some(ino)
                    && row["target"]["file_offset"].as_u64() == Some(place)
            })
            .map(|row| row["calls"].as_u64().expect("call count"))
            .sum();
        assert_eq!(
            counted, after,
            "{what}: calls counted of those made after the hook at {place}"
        );
        counted_total += counted;
    }
    (counted_total, named_total)
}

/// Whether the hook of the second provider's `C_Initialize` is attached.
fn late_initialize_hooked(engine: &Engine, session: &crate::attach::Session) -> bool {
    engine.plan().slots.iter().any(|slot| {
        slot.object_path.ends_with("late.so")
            && slot.names.iter().any(|name| name == "C_Initialize")
            && session.has_slot_link(slot.index)
    })
}

/// Hooks skipped while additions are closed are attached by a later tick
/// (KI-54). The kernel's own load record of a real process is applied with
/// additions closed, as during a pause cleanup. The process loads nothing
/// after that, so only the owed request can bring the hooks back. The program
/// calls while they are held back and again after they came, and the report
/// must count each call or name its time.
#[test]
#[ignore = "privileged: live BPF system capture; run as root with --ignored --test-threads=1 under the privileged lane"]
fn busy_host_load_during_closed_additions_is_hooked_later() {
    const WHAT: &str = "closed-additions";
    assert_privileged_lane(WHAT);
    let fixtures = FixtureBuild::compile_all(WHAT);
    // Nothing is named: a named file gets its hooks at the start, and naming
    // only the first library would leave the second one out.
    let (mut engine, mut session) = start_live_system_capture(Vec::new(), WHAT);
    let program = LateLoader::spawn(&fixtures, WHAT);
    let deadline = Instant::now() + SETTLE_DEADLINE;
    let view = loop {
        live_tick(&mut engine, &mut session, WHAT);
        if let Some(view) = program.hooked_view(&engine) {
            break view;
        }
        assert!(Instant::now() < deadline, "{WHAT}: the loader never armed");
        std::thread::sleep(Duration::from_millis(20));
    };
    while !engine.refresh_queue.is_empty() {
        live_tick(&mut engine, &mut session, WHAT);
        assert!(Instant::now() < deadline, "{WHAT}: startup never settled");
    }

    program.load(WHAT);
    let mut collect = Engine::collect_discovery_records;
    let mut rounds = 0;
    while !engine.attach_debt.closed_skip_debt.contains_key(&view) {
        rounds += 1;
        assert!(rounds < 200, "{WHAT}: the load was never skipped");
        let (records, malformed) = Engine::collect_discovery_records(&mut session).unwrap();
        engine
            .apply_discovery_batch_with(
                &mut session,
                records,
                malformed,
                false,
                false,
                &mut collect,
                None,
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(10));
    }
    let owed = engine.attach_debt.closed_skip_debt[&view].clone();
    println!("{WHAT}: owed after {rounds} rounds: {owed:?}");
    assert_eq!(late_hooks(&engine, &session).1, 0, "{WHAT}: held back");
    program.call(WHAT);
    program.use_table(WHAT);

    let deadline = Instant::now() + SETTLE_DEADLINE;
    while engine.attach_debt.closed_skip_debt.contains_key(&view) {
        assert!(
            Instant::now() < deadline,
            "{WHAT}: still unhooked: {:?}",
            engine.attach_debt.closed_skip_debt[&view]
        );
        live_tick(&mut engine, &mut session, WHAT);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_module_joined(&engine, program.child.pid(), &fixtures.late, WHAT);
    let (planned, attached) = late_hooks(&engine, &session);
    assert!(planned > 0, "{WHAT}: its functions are planned");
    assert_eq!(planned, attached, "{WHAT}: planned hooks are attached");
    program.call_again(WHAT);
    while !(late_initialize_hooked(&engine, &session) && engine.refresh_queue.is_empty()) {
        assert!(Instant::now() < deadline, "{WHAT}: the table was never hooked");
        live_tick(&mut engine, &mut session, WHAT);
        std::thread::sleep(Duration::from_millis(20));
    }
    program.use_again(WHAT);
    engine.settle_frame_deferrals_at_capture_end();
    assert!(
        !engine
            .publish
            .counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == super::UNPAID_SKIP_SUBJECT),
        "{WHAT}: the work was done, so nothing is reported missing"
    );
    let made = program.made();
    assert_eq!(made.len(), 20, "{WHAT}: the program's own list");
    let report = crate::run::publish_profile_report_for_test(
        &mut engine,
        &mut session,
        &Scope::System,
        &fixtures.dir.path().join("report.json"),
    )
    .unwrap_or_else(|error| panic!("{WHAT}: no report: {error:#}"));
    let (counted, named) =
        assert_every_call_is_counted_or_named(WHAT, &report, &fixtures.late, &made);
    println!("{WHAT}: {counted} counted and {named} named of {} calls", made.len());
    assert_eq!(
        (counted, named),
        (10, 10),
        "{WHAT}: the calls after the hooks are counted, the earlier ones named"
    );
    program.end();
}

/// Real process exits past the exit ledger's bound leave the capture whole:
/// the ledger forgets settled exits, so an ordinary busy machine never makes
/// the report partial.
#[test]
#[ignore = "privileged: live BPF system capture; run as root with --ignored --test-threads=1 under the privileged lane"]
fn busy_host_exits_past_the_ledger_bound_leave_no_gap() {
    const WHAT: &str = "exit-ledger";
    assert_privileged_lane(WHAT);
    let fixtures = FixtureBuild::compile_all(WHAT);
    let (mut engine, mut session) = start_live_system_capture(vec![fixtures.early.clone()], WHAT);
    let target = MAX_SCAN_PIDS + MAX_SCAN_PIDS / 2;
    let started = Instant::now();
    let mut exited = 0;
    while exited < target {
        let mut burst: Vec<_> = (0..32)
            .map(|_| {
                Command::new("/bin/true")
                    .env_clear()
                    .stdin(Stdio::null())
                    .die_with_parent()
                    .spawn()
                    .unwrap()
            })
            .collect();
        for child in &mut burst {
            child.wait().unwrap();
        }
        exited += burst.len();
        live_tick(&mut engine, &mut session, WHAT);
    }
    let recorded = engine.leader_exit.order.recorded;
    println!(
        "{WHAT}: {exited} own exits in {:?}; ledger took {recorded}, holds {}",
        started.elapsed(),
        engine.leader_exit.order.exits.len()
    );
    // The ledger forgets settled exits, so what it holds says nothing: what
    // it took must pass its bound, or nothing below is about a full ledger.
    assert!(
        recorded > MAX_SCAN_PIDS as u64,
        "{WHAT}: {recorded} exits reached the ledger, its bound is {MAX_SCAN_PIDS}"
    );
    let overflow: Vec<_> = engine
        .publish
        .counters
        .object_skips
        .iter()
        .filter(|skip| skip.reason == EXIT_ORDER_LEDGER_OVERFLOW_REASON)
        .collect();
    assert!(overflow.is_empty(), "{WHAT}: {overflow:?}");
}

/// Rows that say a process ended while discovery examined it.
fn mid_flight_rows(engine: &Engine) -> Vec<&Skipped> {
    engine
        .publish
        .counters
        .object_skips
        .iter()
        .filter(|skip| crate::render::capture_skipped_out(skip).reason == MID_FLIGHT_REASON)
        .collect()
}

/// Four lanes that each start short-lived processes one after another, some of
/// them ended early, so that exits land on different steps.
const STORM_SH: &str = r#"
round=$1
while [ ! -e "$2" ]; do
    round=$((round + 1))
    /bin/sh -c 'exec sleep 0.0$0' $((round % 10)) &
    sleep 0.0$((round % 4))
    kill $! 2>/dev/null
    wait $!
done
echo $((round - $1))
"#;

/// The lanes run outside this process: a fork holds every allocator lock of
/// its process while it copies the memory map, so lanes in the test's own
/// threads would stop the engine and not only load the machine.
struct Storm {
    stop: PathBuf,
    lanes: Vec<std::process::Child>,
}

impl Storm {
    fn start(dir: &Path) -> Self {
        let stop = dir.join("storm-stop");
        let lanes = (0..4)
            .map(|lane| {
                Command::new("/bin/sh")
                    .args(["-c", STORM_SH, "storm", &lane.to_string()])
                    .arg(&stop)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .die_with_parent()
                    .spawn()
                    .unwrap()
            })
            .collect();
        Self { stop, lanes }
    }

    /// Ends the lanes; how many processes they started and reaped, besides the
    /// `sleep` between two of them.
    fn stop(self) -> u64 {
        std::fs::write(&self.stop, b"").unwrap();
        self.lanes
            .into_iter()
            .map(|lane| {
                let output = lane.wait_with_output().unwrap();
                String::from_utf8(output.stdout).unwrap().trim().parse::<u64>().unwrap()
            })
            .sum()
    }
}

/// Short-lived processes that never load a provider end at every step of
/// discovery on a busy machine. None of them is a gap, and a provider loaded
/// by a program that stays is still found and hooked.
#[test]
#[ignore = "privileged: live BPF system capture; run as root with --ignored --test-threads=1 under the privileged lane"]
fn busy_host_storm_of_unrelated_processes_leaves_no_gap() {
    const WHAT: &str = "exec-storm";
    assert_privileged_lane(WHAT);
    let fixtures = FixtureBuild::compile_all(WHAT);
    // Nothing is named: a named file gets its hooks at the start, and naming
    // only the first library would leave the second one out.
    let (mut engine, mut session) = start_live_system_capture(Vec::new(), WHAT);
    let storm = Storm::start(fixtures.dir.path());
    let program = LateLoader::spawn(&fixtures, WHAT);
    let started = Instant::now();
    let mut ticks = 0;
    let (mut armed, mut hooked, mut table_hooked) = (None, None, None);
    let mut hooks_before_the_table = 0;
    // The storm goes on for a while after the provider's table is hooked, and
    // past the bound of the exit ledgers.
    while started.elapsed() < Duration::from_secs(180)
        && (engine.pid_descendant_gaps() <= MAX_SCAN_PIDS as u64 + 128
            || table_hooked
                .is_none_or(|at: Duration| started.elapsed() < at + Duration::from_secs(20)))
    {
        live_tick(&mut engine, &mut session, WHAT);
        ticks += 1;
        if armed.is_none() && program.hooked_view(&engine).is_some() {
            armed = Some(started.elapsed());
            program.load(WHAT);
        }
        let (planned, attached) = late_hooks(&engine, &session);
        if hooked.is_none() && planned > 0 && planned == attached {
            hooked = Some(started.elapsed());
            hooks_before_the_table = planned;
            program.call(WHAT);
            let calls = late_calls(&engine, &mut session, program.child.pid());
            assert_eq!(calls, 5, "{WHAT}: every call of the getter");
        } else if hooked.is_some()
            && table_hooked.is_none()
            && planned > hooks_before_the_table
            && planned == attached
        {
            // The provider fills its table in the first of those calls, so
            // only their reports bring the hooks of its functions.
            table_hooked = Some(started.elapsed());
            program.use_table(WHAT);
            let calls = late_calls(&engine, &mut session, program.child.pid());
            assert_eq!(calls, 5, "{WHAT}: every call through the reported table");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let stormed = storm.stop();
    let took = started.elapsed();
    println!("{WHAT}: {stormed} processes started and ended in {took:?}");
    println!(
        "{WHAT}: loader hooked after {armed:?}, provider after {hooked:?}, its table after {table_hooked:?}, {ticks} ticks, \
         {} views, {} processes ended unseen; engine time {}",
        engine.view_table.views.len(),
        engine.pid_descendant_gaps(),
        engine.stage_timings.ops_line(),
    );
    assert!(hooked.is_some(), "{WHAT}: the provider was never hooked");
    assert!(table_hooked.is_some(), "{WHAT}: the reported table was never hooked");
    assert!(
        engine.pid_descendant_gaps() > MAX_SCAN_PIDS as u64,
        "{WHAT}: too few processes for the exit ledgers' bound"
    );
    program.end();
    println!("{WHAT}: {} deep scans", engine.turnover.deep_scans);
    // The end of a capture withdraws what later passes settled.
    engine.withdraw_completed_quantum_deferrals();
    let rows = mid_flight_rows(&engine);
    assert!(
        rows.is_empty(),
        "{WHAT}: {rows:?}; doubted {:?}, stands {}, unread {:?}",
        engine.retire.doubted_views,
        engine.retire.doubt_stands,
        engine.tick.unread
    );
    let overflowed: Vec<_> = engine
        .publish
        .counters
        .object_skips
        .iter()
        .filter(|skip| skip.reason.contains("ledger overflowed"))
        .collect();
    assert!(overflowed.is_empty(), "{WHAT}: {overflowed:?}");
}

/// A process that loads a provider, calls it and dies at some step of
/// discovery is never silent: it is counted as unseen, or a row names the
/// loss. On a busy host another process can raise the count too, so the test
/// can miss a silent loss but never invent one.
#[test]
#[ignore = "privileged: live BPF system capture; run as root with --ignored --test-threads=1 under the privileged lane"]
fn busy_host_provider_process_that_dies_mid_scan_is_never_silent() {
    const WHAT: &str = "exec-provider-dies";
    const ROUNDS: u64 = 16;
    assert_privileged_lane(WHAT);
    let mut fixtures = FixtureBuild::compile_all(WHAT);
    // A provider of its own for each round: hooks are per file.
    let providers: Vec<PathBuf> = (0..ROUNDS)
        .map(|round| {
            let copy = fixtures.dir.path().join(format!("provider-{round}.so"));
            std::fs::copy(&fixtures.early, &copy).unwrap();
            copy
        })
        .collect();
    let (mut engine, mut session) = start_live_system_capture(providers.clone(), WHAT);
    let (mut hooked_rounds, mut counted_rounds) = (0, 0);
    for (round, provider) in providers.iter().enumerate() {
        let gaps = engine.pid_descendant_gaps();
        fixtures.late = provider.clone();
        // Both files exist before the start: it loads and calls at once.
        for step in ["load", "call"] {
            std::fs::write(fixtures.dir.path().join(step), b"").unwrap();
        }
        let program = LateLoader::spawn(&fixtures, WHAT);
        let lifetime = Duration::from_millis(round as u64 * 12);
        let ender = std::thread::spawn(move || {
            wait_for_line(&program.child, "CALLED", WHAT);
            std::thread::sleep(lifetime);
            program.end();
        });
        let mut hooked = false;
        let mut after_end = 0;
        while after_end < 3 {
            after_end += u32::from(ender.is_finished());
            live_tick(&mut engine, &mut session, WHAT);
            hooked |= engine.plan().slots.iter().any(|slot| {
                Path::new(&slot.object_path) == provider.as_path()
                    && session.has_slot_link(slot.index)
            });
        }
        ender.join().unwrap();
        let counted = engine.pid_descendant_gaps() > gaps;
        hooked_rounds += u32::from(hooked);
        counted_rounds += u32::from(counted);
        // The first calls come before any hook, so hooks alone are no answer.
        assert!(
            counted || !mid_flight_rows(&engine).is_empty(),
            "{WHAT}: round {round} left no trace (hooked: {hooked})"
        );
    }
    println!("{WHAT}: {ROUNDS} rounds, {hooked_rounds} hooked, {counted_rounds} counted");
}

/// The stand-still scene of the settle wait: one queued record of an owned
/// process, and a live frame with the given work budget. The test process
/// is held as a view, because a frame with no view at all ends the capture.
fn stand_still_scene(frame_work_budget_ns: u64) -> SettleReport {
    let mut engine = Engine::empty();
    engine
        .view_table
        .views
        .push(ProcessView::open(ProcessViewId::for_test(1), std::process::id()).unwrap());
    // No process has this number: the owned one is gone by now.
    let pid = 5_000_000;
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
    record.pid_tgid = u64::from(pid) << 32;
    record.hook_ts_ns = u64::MAX;
    engine.frame.frame_work_budget_ns = frame_work_budget_ns;
    engine
        .intake
        .pending_discovery_records
        .push(QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        });
    settle_episode(
        &mut engine,
        &mut ScriptedSession::default(),
        &BTreeSet::from([pid]),
        "stand-still",
        SettleLimits {
            stall: Duration::from_millis(300),
            hard_end: Duration::from_secs(30),
        },
    )
}

/// The settle wait is red when the records stand still: a frame with no
/// work budget leaves the queued record where it is.
#[test]
#[should_panic(expected = "nothing moved for 300ms")]
fn settle_wait_fails_when_the_queued_records_stand_still() {
    stand_still_scene(0);
}

/// The same scene with a frame that may work settles.
#[test]
fn settle_wait_ends_when_the_queued_records_drain() {
    assert!(stand_still_scene(u64::MAX).ticks >= 1);
}
