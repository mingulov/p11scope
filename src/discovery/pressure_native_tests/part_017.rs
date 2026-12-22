/// A program that holds one provider from its start, which gets its loader
/// hooked, loads a second one when told to and calls that one when told again.
const LATE_LOADER_C: &str = r#"
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
typedef unsigned long (*get_list)(void **);
static void wait_for(const char *path) { while (access(path, F_OK)) usleep(2000); }
int main(int argc, char **argv) {
    if (argc != 5 || !dlopen(argv[4], RTLD_NOW)) return 2;
    puts("READY"); fflush(stdout);
    wait_for(argv[2]);
    void *handle = dlopen(argv[1], RTLD_NOW);
    get_list get = handle ? (get_list)dlsym(handle, "C_GetFunctionList") : 0;
    if (!get) return 3;
    puts("LOADED"); fflush(stdout);
    wait_for(argv[3]);
    void *list = 0;
    for (int i = 0; i < 5; i++) if (get(&list)) return 4;
    puts("CALLED"); fflush(stdout);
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

/// Hooks skipped while additions are closed are attached by a later tick
/// (KI-54). The kernel's own load record of a real process is applied with
/// additions closed, as during a pause cleanup. The process loads nothing
/// after that, so only the owed request can bring the hooks back.
#[test]
#[ignore = "privileged: live BPF system capture; run as root with --ignored --test-threads=1 under the privileged lane"]
fn busy_host_load_during_closed_additions_is_hooked_later() {
    const WHAT: &str = "closed-additions";
    assert_privileged_lane(WHAT);
    let fixtures = FixtureBuild::compile_all(WHAT);
    let dir = fixtures.dir.path();
    let source = dir.join("late-loader.c");
    std::fs::write(&source, LATE_LOADER_C).unwrap();
    let program = dir.join("late-loader");
    compile(&program, &["-O1"], &source);
    let (load, call) = (dir.join("load"), dir.join("call"));
    let (mut engine, mut session) =
        start_live_system_capture(vec![fixtures.early.clone(), fixtures.late.clone()], WHAT);

    let log = dir.join("late-loader.log");
    let mut child = LiveChild {
        role: "late",
        child: Command::new(&program)
            .arg(&fixtures.late)
            .arg(&load)
            .arg(&call)
            .arg(&fixtures.early)
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&log).unwrap())
            .die_with_parent()
            .spawn()
            .unwrap(),
        log,
    };
    let pid = child.pid();
    wait_for_line(&child, "READY", WHAT);
    let deadline = Instant::now() + SETTLE_DEADLINE;
    let view = loop {
        live_tick(&mut engine, &mut session, WHAT);
        let armed = engine
            .view_table
            .views
            .iter()
            .map(|view| (view.id(), view.pid()))
            .find(|(view, owner)| {
                *owner == pid && !engine.loader_registry.ids_for_view(*view).is_empty()
            });
        if let Some((view, _)) = armed {
            break view;
        }
        assert!(Instant::now() < deadline, "{WHAT}: the loader never armed");
        std::thread::sleep(Duration::from_millis(20));
    };
    while !engine.refresh_queue.is_empty() {
        live_tick(&mut engine, &mut session, WHAT);
        assert!(Instant::now() < deadline, "{WHAT}: startup never settled");
    }

    std::fs::write(&load, b"").unwrap();
    wait_for_line(&child, "LOADED", WHAT);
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
    assert_module_joined(&engine, pid, &fixtures.late, WHAT);
    let unlinked: Vec<_> = engine
        .plan()
        .slots
        .iter()
        .filter(|slot| slot.object_path.ends_with("late.so") && !session.has_slot_link(slot.index))
        .map(|slot| slot.index)
        .collect();
    assert!(unlinked.is_empty(), "{WHAT}: slots without a hook: {unlinked:?}");
    std::fs::write(&call, b"").unwrap();
    wait_for_line(&child, "CALLED", WHAT);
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
    let _ = child.terminate(WHAT);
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
    println!(
        "{WHAT}: {exited} own exits in {:?}; ledger holds {}",
        started.elapsed(),
        engine.leader_exit.order.exits.len()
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
        .filter(|skip| crate::render::capture_skipped_out(skip).reason == "process exited mid-flight")
        .collect()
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
    let early = fixtures.early.clone();
    let (mut engine, mut session) = start_live_system_capture(vec![early.clone()], WHAT);
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        for lane in 0..4u64 {
            let stop = &stop;
            scope.spawn(move || {
                // Different lifetimes, so exits land on different steps.
                let mut round = lane;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    round += 1;
                    let mut child = Command::new("/bin/sh")
                        .args(["-c", "exec sleep 0.0$0"])
                        .arg((round % 10).to_string())
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .die_with_parent()
                        .spawn()
                        .unwrap();
                    std::thread::sleep(Duration::from_millis(round % 40));
                    let _ = child.kill();
                    child.wait().unwrap();
                }
            });
        }
        let mut group = SmallGroup::spawn(&fixtures, &fixtures.late, WHAT);
        let pid = group.children[0].pid();
        let started = Instant::now();
        let mut hooked = None;
        let mut ticks = 0;
        // The storm goes on for a while after the provider is hooked.
        while started.elapsed() < Duration::from_secs(120)
            && hooked.is_none_or(|at: Duration| started.elapsed() < at + Duration::from_secs(20))
        {
            live_tick(&mut engine, &mut session, WHAT);
            ticks += 1;
            let planned = |slot: &crate::plan::Slot| slot.object_path.ends_with("early.so");
            if hooked.is_none() && engine.plan().slots.iter().any(planned) {
                hooked = Some(started.elapsed());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        println!(
            "{WHAT}: hooked after {hooked:?}, {ticks} ticks, {} views, holder retained {}, {:?}",
            engine.view_table.views.len(),
            engine.view_table.views.iter().any(|view| view.pid() == pid),
            engine.publish.counters.object_skips,
        );
        assert_module_joined(&engine, pid, &early, WHAT);
        group.release_and_wait_ledgers(WHAT);
        group.terminate_all(WHAT);
    });
    println!("{WHAT}: {} deep scans", engine.turnover.deep_scans);
    let rows = mid_flight_rows(&engine);
    assert!(rows.is_empty(), "{WHAT}: {rows:?}");
}
