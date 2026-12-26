    impl FakeIo {
        /// The scripted start times for one sample, read after its states.
        fn scripted_starts(&mut self) -> Result<BTreeMap<u32, u64>, String> {
            if let Some(starts) = self.starts.pop_front() {
                return starts;
            }
            // Unscripted tasks date at tick zero, matching the default test
            // baseline; a scripted birth dates against the scripted attach.
            Ok(self.last_states.keys().map(|tid| (*tid, 0)).collect())
        }
    }

    fn successful_io(records: Vec<DiscoveryRecord>) -> FakeIo {
        let mut queue: VecDeque<_> = records
            .into_iter()
            .map(|record| Ok(Some(DiscoveryItem::Record(record))))
            .collect();
        queue.push_back(Ok(None));
        queue.push_back(Ok(None));
        FakeIo {
            now: [10, 11].into_iter().map(Ok).collect(),
            states: VecDeque::from([Ok(stopped()), Ok(stopped()), Ok(stopped())]),
            queue,
            authorization: Some(PAUSE_REQUESTED),
            ..FakeIo::default()
        }
    }

    /// Looks owed after an arm run while the armed pause is idle, and wait
    /// while a hook has the child.
    #[test]
    fn an_idle_armed_service_makes_the_owed_looks() {
        for (key, looks) in [(PAUSE_ARMED, 1), (PAUSE_REQUESTED, 0)] {
            let mut io = FakeIo {
                authorization: Some(key),
                ..FakeIo::default()
            };
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.armed = true;
            coordinator.ring_loss_baseline = io.fallback_ring_loss;
            let _ = coordinator.service(&mut io);
            let made = io.events.iter().filter(|event| **event == "look").count();
            assert_eq!(made, looks, "{key}: {:?}", io.events);
        }
    }

    /// The real adapter gives such a look its live frame.
    #[test]
    fn the_session_adapter_serves_an_owed_look() {
        let child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
        let (mut engine, owner) = Engine::armed_loader_context(child.pid());
        let mut session = ScriptedSession::with_records([], 16);
        engine.owe_look_for_test(owner);
        assert!(engine.owes_a_look());
        with_session_io(&mut engine, &mut session, &child, |io| {
            io.look_after_arms(&mut None).expect("the look is served")
        });
        assert!(!engine.owes_a_look());
    }

    /// p11-kit's proxy loads its modules inside one getter call. Each stop
    /// that shows something new keeps the chain going, so the getter's return
    /// is held after any number of modules.
    #[test]
    fn stops_that_show_a_new_provider_do_not_use_up_the_chain() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.service(&mut io).unwrap();
        for stop in 0..3 * usize::from(MAX_SUCCESSORS_PER_ARM) {
            assert!(coordinator.is_armed(), "stop {stop}");
            // One of a module's three stops shows it.
            io.providers_known += usize::from(stop % 3 == 0);
            queue_next_stop(&mut io);
            coordinator.service(&mut io).unwrap();
        }
        assert!(coordinator.is_armed(), "the getter's return is held");
        assert_eq!(coordinator.counters().partial, 0);
    }

    /// The end of the chain stays: a provider that comes and goes, or a getter
    /// that hands out the same table each time, shows nothing new.
    #[test]
    fn a_provider_seen_before_does_not_prolong_the_chain() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.providers_known = 2;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.service(&mut io).unwrap();
        let mut stops = 1;
        while coordinator.is_armed() {
            io.providers_known = if stops % 2 == 0 { 2 } else { 0 };
            queue_next_stop(&mut io);
            coordinator.service(&mut io).unwrap();
            stops += 1;
            assert!(stops <= usize::from(MAX_SUCCESSORS_PER_ARM) + 1);
        }
        assert_eq!(stops, usize::from(MAX_SUCCESSORS_PER_ARM) + 1);
        assert_eq!(io.authorization, None, "no key is left behind");
    }

    /// The stops of a child that shows a new table at each of them, each held
    /// for `held_ns`, until the chain ends; and the I/O after it.
    fn stops_with_a_new_table_each(held_ns: u64) -> (u32, FakeIo) {
        let mut io = successful_io(vec![record(10, 0, false)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.service(&mut io).unwrap();
        io.apply_takes_ns = held_ns;
        let mut stops = 1;
        while coordinator.is_armed() {
            io.providers_known += 1;
            queue_next_stop(&mut io);
            coordinator.service(&mut io).unwrap();
            stops += 1;
            assert!(stops < 1_000, "the holds have no end");
        }
        assert_eq!(coordinator.counters().partial, 0);
        assert_eq!(io.authorization, None, "no key is left behind");
        (stops, io)
    }

    /// Each new table gives the budget of stops back, but a run has a total,
    /// in number and in time, and the report says when it was used up.
    #[test]
    fn a_child_that_always_shows_a_new_table_is_not_held_for_ever() {
        let own = u32::from(MAX_SUCCESSORS_PER_ARM) + 1;
        let (stops, io) = stops_with_a_new_table_each(0);
        assert_eq!(stops, own + renewed_stops::MAX_RENEWED_STOPS);
        assert_eq!(io.unpaused_publications, 1);

        let held_ns = 100_000_000;
        let (stops, io) = stops_with_a_new_table_each(held_ns);
        let renewed = u64::from(stops - own);
        assert!(renewed >= 40, "{renewed} stops of 100 ms fit in 5 s");
        assert!(renewed * held_ns <= renewed_stops::MAX_RENEWED_HOLD_NS, "{renewed}");
        assert_eq!(io.unpaused_publications, 1);
    }

    /// A new program has its own providers: fewer than the old one had are new
    /// all the same.
    #[test]
    fn a_new_program_starts_with_nothing_seen() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.providers_known = 9;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.service(&mut io).unwrap();
        for _ in 1..MAX_SUCCESSORS_PER_ARM {
            queue_next_stop(&mut io);
            coordinator.service(&mut io).unwrap();
        }
        assert_eq!(coordinator.successors_left, 0);
        io.program = 1;
        io.providers_known = 1;
        queue_next_stop(&mut io);
        coordinator.service(&mut io).unwrap();
        assert!(coordinator.is_armed());
    }

    /// `C_GetInterfaceList` writes one record for each interface it returns.
    /// They are of one thread, which is held, so the chain goes on.
    #[test]
    fn several_records_of_one_thread_do_not_end_the_chain() {
        let list = [
            record(10, 0, false),
            record(10, COALESCED_NO_HELPER_RC, true),
            record(10, COALESCED_NO_HELPER_RC, true),
        ];
        let mut io = successful_io(list.to_vec());
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.service(&mut io).unwrap();
        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        assert!(coordinator.is_armed());
    }

    /// A provider: a getter and a table of 68 functions. `MODULES` makes it a
    /// proxy like p11-kit's: its getter loads that many other providers, calls
    /// their getters, and only then hands out a table it builds in memory. Its
    /// first function loads one more library, as C_Initialize often does.
    const PROXY_AND_MODULES: &str = r#"
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
static void first_call(void) {
#ifdef MODULES
    dlopen("libm.so.6", RTLD_NOW);
#endif
}
#define F(n) static unsigned long f##n(void *a) { (void)a; if (n == 10) first_call(); return 0; }
#define T(n) (void *)f##n,
#define TEN(X, d) X(d##0) X(d##1) X(d##2) X(d##3) X(d##4) X(d##5) X(d##6) X(d##7) X(d##8) X(d##9)
#define ALL(X) TEN(X, 1) TEN(X, 2) TEN(X, 3) TEN(X, 4) TEN(X, 5) TEN(X, 6) \
    X(70) X(71) X(72) X(73) X(74) X(75) X(76) X(77)
ALL(F)
static void *const functions[68] = { ALL(T) };
struct list { unsigned char version[2]; void *functions[68]; };
unsigned long C_GetFunctionList(struct list **out) {
#ifdef MODULES
    for (int i = 0; i < MODULES; i++) {
        char path[4096];
        struct list *inner;
        snprintf(path, sizeof path, "%s/module%d.so", DIR, i);
        void *lib = dlopen(path, RTLD_NOW | RTLD_LOCAL);
        unsigned long (*get)(struct list **) = lib ? dlsym(lib, "C_GetFunctionList") : 0;
        if (!get || get(&inner)) return 5;
    }
#endif
    struct list *made = calloc(1, sizeof *made);
    if (!made) return 2;
    made->version[0] = 2;
    made->version[1] = 40;
    for (int i = 0; i < 68; i++) made->functions[i] = functions[i];
    *out = made;
    return 0;
}
"#;

    /// A short program: it asks the proxy for its table once, makes 21 calls
    /// at once and ends.
    const SHORT_PROXY_USER: &str = r#"
#include <dlfcn.h>
struct list { unsigned char version[2]; unsigned long (*functions[68])(void *); };
int main(void) {
    struct list *table;
    void *lib = dlopen(PROVIDER, RTLD_NOW);
    unsigned long (*get)(struct list **) = lib ? dlsym(lib, "C_GetFunctionList") : 0;
    if (!get || get(&table)) return 3;
    for (int i = 0; i < 21; i++)
        if (table->functions[i % 7](0)) return 4;
    return 0;
}
"#;

    /// Builds the proxy and its modules in `dir` and returns the proxy.
    fn build_proxy(dir: &std::path::Path, modules: usize) -> std::path::PathBuf {
        let source = dir.join("provider.c");
        std::fs::write(&source, PROXY_AND_MODULES).unwrap();
        let build = |name: String, defines: &[String]| {
            let library = dir.join(name);
            let built = std::process::Command::new("cc")
                .args(["-O1", "-shared", "-fPIC", "-o"])
                .arg(&library)
                .args(defines)
                .arg(&source)
                .arg("-ldl")
                .status()
                .expect("cc runs");
            assert!(built.success());
            library
        };
        for module in 0..modules {
            // The soname keeps the files apart.
            build(
                format!("module{module}.so"),
                &[format!("-Wl,-soname,module{module}.so")],
            );
        }
        build(
            "proxy.so".into(),
            &[
                "-Wl,-soname,proxy.so".into(),
                format!("-DMODULES={modules}"),
                format!("-DDIR=\"{}\"", dir.display()),
            ],
        )
    }

    /// The release program under test. A pause gives the stopped program half
    /// a second for each step; the unoptimised program that cargo builds for
    /// tests can need more than that to read what the proxy loads.
    fn release_observer() -> std::path::PathBuf {
        std::env::var_os("P11SCOPE_E2E_RELEASE_OBSERVER")
            .expect("set P11SCOPE_E2E_RELEASE_OBSERVER to p11scope of `cargo build --release`")
            .into()
    }

    /// `run` of the release program over `program`: its report.
    fn run_released(dir: &std::path::Path, program: &std::path::Path) -> serde_json::Value {
        let report = dir.join("report.json");
        let run = std::process::Command::new(release_observer())
            .args(["run", "--duration", "60s", "-o"])
            .arg(&report)
            .arg("--")
            .arg(program)
            .output()
            .expect("the release program runs");
        let said = String::from_utf8_lossy(&run.stderr);
        eprintln!("{said}");
        assert!(run.status.success(), "the run failed: {}", run.status);
        let text = std::fs::read(&report).expect("report exists");
        serde_json::from_slice(&text).expect("valid JSON")
    }

    /// p11-kit's shape, used by a short program: the getter loads eight
    /// modules, about 24 stops, and hands out a table that exists only in
    /// memory. The program is still held when the getter returns, so the
    /// getter and each of the 21 calls are counted. It used to run on after 17 stops and end before
    /// the table had a single hook. The library loaded by the first call used
    /// to cost the table its hooks again, because no scan can see it.
    #[test]
    #[ignore = "privileged: a short program calls a proxy whose getter loads eight providers, and each call is counted (root, BPF, cc)"]
    fn privileged_pause_short_proxy_calls_are_all_counted_lp64() {
        let dir = wrapper_work_dir("short-proxy");
        let proxy = build_proxy(&dir, 8);
        let program = build_child_of("short-proxy", &dir, SHORT_PROXY_USER, &proxy);
        let document = run_released(&dir, &program);
        let modules = document["capture"]["modules"].as_array().expect("modules");
        let digest = modules
            .iter()
            .find(|module| module["path"].as_str().is_some_and(|path| path.ends_with("/proxy.so")))
            .map(|module| &module["sha256"])
            .expect("the proxy's row");
        let counted: u64 = document["functions"]
            .as_array()
            .expect("functions")
            .iter()
            .filter(|function| &function["module"]["sha256"] == digest)
            .map(|function| function["calls"].as_u64().unwrap())
            .sum();
        let evidence = &document["evidence"];
        let stops = evidence["pause_confirmed"].as_u64().expect("pause_confirmed");
        assert_eq!(
            (counted, evidence["pause_partial"].as_u64()),
            (1 + 21, Some(0)),
            "{stops} stops, {}",
            evidence["skipped"]
        );
        assert!(stops > u64::from(MAX_SUCCESSORS_PER_ARM) + 1);
    }
