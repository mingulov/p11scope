
    /// A child that loads and unloads a library forty times, 200 ms apart,
    /// then exits 0. Every load runs the dynamic loader's hook, so it keeps
    /// meeting the pause; it finishes only if nothing leaves it stopped.
    fn loader_loop(dir: &std::path::Path) -> std::path::PathBuf {
        let source = dir.join("loader_loop.c");
        let program = dir.join("loader_loop");
        std::fs::write(
            &source,
            r#"
#include <dlfcn.h>
#include <unistd.h>
int main(void) {
    for (int i = 0; i < 40; i++) {
        void *lib = dlopen("libm.so.6", RTLD_NOW);
        if (!lib) return 3;
        dlclose(lib);
        usleep(200000);
    }
    return 0;
}
"#,
        )
        .unwrap();
        let built = std::process::Command::new("cc")
            .args(["-O1", "-o"])
            .arg(&program)
            .arg(&source)
            .arg("-ldl")
            .status()
            .expect("cc runs");
        assert!(built.success());
        program
    }

    /// `run --pause auto` over the loop, with one map step raced by a real
    /// hook. The duration is far past the loop's end: a child left stopped
    /// reaches it still running.
    fn raced_run(cell: &str, point: cell::race::Point) -> crate::run::OwnedRunOutcome {
        let _signal_guard = crate::run::ActualSignalTestGuard::hold();
        let dir = wrapper_work_dir(cell);
        let program = loader_loop(&dir);
        let argv: Vec<std::ffi::OsString> = vec![
            "run".into(),
            "--duration".into(),
            "60s".into(),
            "-o".into(),
            dir.join("raced.json").into(),
            "--".into(),
            program.into(),
        ];
        let crate::cli::Command::Run(args) = crate::cli::parse(argv).expect("the run parses")
        else {
            panic!("expected an owned run");
        };
        assert_eq!(args.pause, PausePolicy::Auto);
        cell::race::hold(point);
        let outcome = crate::run::run_owned(&args).expect("the race never ends the capture");
        assert_eq!(cell::race::wins(), 1, "a real hook won inside the held step");
        assert_eq!(
            outcome.child_exit_code,
            Some(0),
            "the child ran to its own end"
        );
        outcome
    }

    /// A hook that wins between a re-arm's insert and its read-back starts an
    /// ordinary cycle. The capture used to end here.
    #[test]
    #[ignore = "privileged: a real loader hook wins a pause re-arm before its read-back (root, BPF, cc)"]
    fn privileged_pause_hook_wins_inside_a_rearm_lp64() {
        let outcome = raced_run("rearm-race", cell::race::Point::Rearm);
        let evidence = &outcome.evidence;
        assert!(evidence.pause_confirmed > u64::from(MAX_SUCCESSORS_PER_ARM));
        assert!(
            evidence
                .skipped
                .iter()
                .all(|skip| skip.reason != crate::render::PAUSE_STOP_DOUBT_REASON),
            "a won arm is certain: {:?}",
            evidence.skipped
        );
    }

    /// A hook that wins between a removal's read and its delete stops the
    /// child and leaves no trace. The child is resumed and the doubt is named
    /// and counted; it used to stay stopped until the capture ended.
    #[test]
    #[ignore = "privileged: a real loader hook wins inside a pause removal and the child still runs on (root, BPF, cc)"]
    fn privileged_pause_hook_wins_inside_a_removal_lp64() {
        let outcome = raced_run("removal-race", cell::race::Point::Removal);
        let evidence = &outcome.evidence;
        assert_eq!(evidence.pause, "partial");
        assert_eq!(evidence.pause_partial, 1);
        assert!(evidence.pause_confirmed >= 3);
        assert_eq!(
            evidence
                .skipped
                .iter()
                .filter(|skip| skip.name == "owned pause"
                    && skip.reason == crate::render::PAUSE_STOP_DOUBT_REASON)
                .count(),
            1,
            "{:?}",
            evidence.skipped
        );
    }
