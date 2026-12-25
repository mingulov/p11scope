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

    /// p11-kit's shape, used by a short program: the getter loads eight
    /// modules, about 24 stops, and hands out a table that exists only in
    /// memory. The program is still held when the getter returns, so each of
    /// its calls is counted. It used to run on after 17 stops and end before
    /// the table had a single hook. The library loaded by the first call used
    /// to cost the table its hooks again, because no scan can see it.
    #[test]
    #[ignore = "privileged: a short program calls a proxy whose getter loads eight providers, and each call is counted (root, BPF, cc)"]
    fn privileged_pause_short_proxy_calls_are_all_counted_lp64() {
        let _signal_guard = crate::run::ActualSignalTestGuard::hold();
        let dir = wrapper_work_dir("short-proxy");
        let proxy = build_proxy(&dir, 8);
        let program = build_child_of("short-proxy", &dir, SHORT_PROXY_USER, &proxy);
        let (outcome, document) = run_built(&dir, program);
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
            .filter(|function| {
                !function["names"]
                    .as_array()
                    .is_some_and(|names| names.iter().any(|name| name == "C_GetFunctionList"))
            })
            .map(|function| function["calls"].as_u64().unwrap())
            .sum();
        let evidence = &outcome.evidence;
        assert_eq!(
            (counted, evidence.pause_partial),
            (21, 0),
            "{} stops, {:?}",
            evidence.pause_confirmed,
            evidence.skipped
        );
        assert!(evidence.pause_confirmed > u64::from(MAX_SUCCESSORS_PER_ARM) + 1);
    }
