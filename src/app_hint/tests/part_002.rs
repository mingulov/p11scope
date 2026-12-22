
    #[test]
    fn sampler_refuses_a_generation_other_than_the_admitted_one() {
        use crate::discovery::caller_registry::read_exe_identity;
        use crate::process::{PidPin, process_start_time};
        use std::process::{Command, Stdio};
        // python3 is a documented test prerequisite
        // (docs/development.md), resolved like the console-script CLI
        // cell.
        let python = {
            let out = Command::new("sh")
                .args(["-c", "command -v python3"])
                .output()
                .expect("sh runs");
            assert!(out.status.success(), "python3 is required for this test");
            String::from_utf8(out.stdout)
                .expect("utf8 path")
                .trim()
                .to_string()
        };
        assert!(python.starts_with('/'), "python3 path: {python}");
        let script = std::env::temp_dir().join(format!(
            "p11scope-app-hint-admitted-{}.py",
            std::process::id()
        ));
        let script_name = script
            .file_name()
            .expect("script file name")
            .to_string_lossy()
            .into_owned();
        std::fs::write(&script, "import time\ntime.sleep(30)\n").expect("write script");
        let mut child = Command::new(&python)
            .arg(&script)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn python sleeper");
        let pid = child.id();
        // Readiness is state, not time: wait until the script name is
        // in the child's cmdline, so the sample below cannot race the
        // exec.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            if cmdline
                .windows(script_name.len())
                .any(|window| window == script_name.as_bytes())
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "python sleeper never execed its script"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let exe = read_exe_identity(pid).expect("child exe identity");
        let admitted = process_start_time(pid).expect("child start time");
        let pin = PidPin::open(pid).expect("child pin");
        let hint = sample_for_pid(pid, Some(&exe), Some(admitted), &pin)
            .expect("the admitted generation keeps its argv hint");
        assert_eq!(hint.value, script_name);
        assert_eq!(hint.source, AppHintSource::Argv);
        assert_eq!(
            sample_for_pid(pid, Some(&exe), Some(admitted.wrapping_add(1)), &pin),
            None,
            "a generation other than the admitted one drops the hint"
        );
        assert_eq!(
            sample_for_pid(pid, Some(&exe), None, &pin),
            None,
            "an unknown admitted generation drops the hint"
        );
        child.kill().ok();
        let _ = child.wait();
        std::fs::remove_file(&script).ok();
    }

    /// Live python sleeper for the sampler twins: resolves `python3`
    /// (a documented test prerequisite), runs a script that sleeps,
    /// and waits for the script name in the child's cmdline so the
    /// sample cannot race the exec. Returns the child, its pid, the
    /// script path, and the script file name; the caller kills, waits,
    /// and removes the script.
    fn spawn_python_sleeper() -> (std::process::Child, u32, std::path::PathBuf, String) {
        use std::process::{Command, Stdio};
        let python = {
            let out = Command::new("sh")
                .args(["-c", "command -v python3"])
                .output()
                .expect("sh runs");
            assert!(out.status.success(), "python3 is required for this test");
            String::from_utf8(out.stdout)
                .expect("utf8 path")
                .trim()
                .to_string()
        };
        assert!(python.starts_with('/'), "python3 path: {python}");
        let script = std::env::temp_dir().join(format!(
            "p11scope-app-hint-fallback-{}.py",
            std::process::id()
        ));
        let script_name = script
            .file_name()
            .expect("script file name")
            .to_string_lossy()
            .into_owned();
        std::fs::write(&script, "import time\ntime.sleep(30)\n").expect("write script");
        let child = Command::new(&python)
            .arg(&script)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn python sleeper");
        let pid = child.id();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            if cmdline
                .windows(script_name.len())
                .any(|window| window == script_name.as_bytes())
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "python sleeper never execed its script"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        (child, pid, script, script_name)
    }

    /// Live python sleeper like `spawn_python_sleeper`, but with a
    /// caller-chosen filename stem (plus a per-process sequence) so one
    /// test can run two sleepers with distinct script names. Returns
    /// the child, its pid, the script path, and the script file name;
    /// the caller kills, waits, and removes the script.
    fn spawn_python_sleeper_stemmed(
        stem: &str,
    ) -> (std::process::Child, u32, std::path::PathBuf, String) {
        use std::process::{Command, Stdio};
        use std::sync::atomic::{AtomicU64, Ordering};
        static SLEEPER_SEQ: AtomicU64 = AtomicU64::new(0);
        let python = {
            let out = Command::new("sh")
                .args(["-c", "command -v python3"])
                .output()
                .expect("sh runs");
            assert!(out.status.success(), "python3 is required for this test");
            String::from_utf8(out.stdout)
                .expect("utf8 path")
                .trim()
                .to_string()
        };
        assert!(python.starts_with('/'), "python3 path: {python}");
        let seq = SLEEPER_SEQ.fetch_add(1, Ordering::Relaxed);
        let script = std::env::temp_dir().join(format!(
            "p11scope-app-hint-{stem}-{}-{seq}.py",
            std::process::id()
        ));
        let script_name = script
            .file_name()
            .expect("script file name")
            .to_string_lossy()
            .into_owned();
        std::fs::write(&script, "import time\ntime.sleep(30)\n").expect("write script");
        let child = Command::new(&python)
            .arg(&script)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn python sleeper");
        let pid = child.id();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            if cmdline
                .windows(script_name.len())
                .any(|window| window == script_name.as_bytes())
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "python sleeper never execed its script"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        (child, pid, script, script_name)
    }

    #[test]
    fn sampler_refuses_a_hint_without_an_admission_pidfd() {
        use crate::discovery::caller_registry::read_exe_identity;
        use crate::process::{PidPin, process_start_time};
        // The pidfd-held admission labels the live sleeper (control);
        // the same pid with a fallback-shaped pin — pidfd missing,
        // start time matching — gets no hint. The tick-granular
        // start-time check cannot exclude a same-tick same-binary
        // reuse, so fallback mode refuses the label outright.
        let (mut child, pid, script, script_name) = spawn_python_sleeper();
        let exe = read_exe_identity(pid).expect("child exe identity");
        let admitted = process_start_time(pid).expect("child start time");
        let pin = PidPin::open(pid).expect("child pin");
        assert!(
            pin.pidfd().is_ok(),
            "this host must grant pidfds for the sampler twins"
        );
        let hint = sample_for_pid(pid, Some(&exe), Some(admitted), &pin)
            .expect("the pidfd-held admission keeps its argv hint");
        assert_eq!(hint.value, script_name);
        assert_eq!(hint.source, AppHintSource::Argv);
        let fallback = PidPin::test_pidfd_fallback(pid, Some(admitted));
        assert_eq!(
            sample_for_pid(pid, Some(&exe), Some(admitted), &fallback),
            None,
            "without an admission pidfd a same-tick reuse would pass \
             the start-time check, so there is no hint"
        );
        child.kill().ok();
        let _ = child.wait();
        std::fs::remove_file(&script).ok();
    }

    #[test]
    fn sampler_refuses_replacement_reads_once_the_original_exited() {
        use crate::discovery::caller_registry::read_exe_identity;
        use crate::process::{PidPin, process_start_time};
        // Numeric PID reuse, modelled deterministically: the original
        // exits and is reaped while its pidfd is held, and the numeric
        // `/proc` reads are redirected to a live same-exe same-tick
        // replacement. A held pidfd preserves the old reference, not
        // the numeric PID's allocation, so every numeric comparison
        // passes — only the original's liveness refuses the label.
        // Births share a clock tick when both forks land inside one
        // 10 ms window, so spawn the pair back to back and retry the
        // pair (never one side: a later fork ticks later) until the
        // start times match.
        let mut pair = None;
        for _ in 0..100 {
            let (mut first, first_pid, first_script, _) =
                spawn_python_sleeper_stemmed("reuse-orig");
            let (mut second, second_pid, second_script, second_name) =
                spawn_python_sleeper_stemmed("reuse-repl");
            let first_start = process_start_time(first_pid).expect("original start time");
            let second_start = process_start_time(second_pid).expect("replacement start time");
            if first_start == second_start {
                pair = Some((
                    first,
                    first_pid,
                    first_script,
                    second,
                    second_pid,
                    second_script,
                    second_name,
                ));
                break;
            }
            first.kill().ok();
            let _ = first.wait();
            second.kill().ok();
            let _ = second.wait();
            std::fs::remove_file(&first_script).ok();
            std::fs::remove_file(&second_script).ok();
        }
        let (
            mut original,
            original_pid,
            original_script,
            mut replacement,
            replacement_pid,
            replacement_script,
            replacement_name,
        ) = pair.expect("a same-tick original/replacement pair");
        let original_exe = read_exe_identity(original_pid).expect("original exe identity");
        let admitted = process_start_time(original_pid).expect("original start time");
        let pin = PidPin::open(original_pid).expect("original pin");
        assert!(
            pin.pidfd().is_ok(),
            "this host must grant pidfds for the sampler twins"
        );
        // Healthy control: the live original keeps its argv hint.
        let control = sample_for_pid(original_pid, Some(&original_exe), Some(admitted), &pin)
            .expect("the live original keeps its argv hint");
        assert_eq!(control.source, AppHintSource::Argv);
        // The reuse model needs identical exe identities and a
        // replacement whose own reads yield a hint, so a `None`
        // below comes from the original's death, not unreadable or
        // unparsed facts.
        let replacement_exe = read_exe_identity(replacement_pid).expect("replacement exe");
        assert_eq!(
            replacement_exe, original_exe,
            "the reuse model needs identical exe identities"
        );
        let replacement_pin = PidPin::open(replacement_pid).expect("replacement pin");
        let replacement_hint = sample_for_pid(
            replacement_pid,
            Some(&replacement_exe),
            Some(admitted),
            &replacement_pin,
        )
        .expect("the replacement reads yield a hint under their own admission");
        assert_eq!(replacement_hint.value, replacement_name);
        original.kill().ok();
        let _ = original.wait();
        assert!(
            !pin.still_the_same(),
            "the reaped original's pidfd must poll ready"
        );
        assert_eq!(
            sample_for_pid_with_proc(
                original_pid,
                Some(&original_exe),
                Some(admitted),
                &pin,
                replacement_pid,
            ),
            None,
            "a dead original must refuse numeric reads even when a same-exe \
             same-tick replacement passes every numeric comparison"
        );
        replacement.kill().ok();
        let _ = replacement.wait();
        std::fs::remove_file(&original_script).ok();
        std::fs::remove_file(&replacement_script).ok();
    }

    #[test]
    fn sampler_refuses_when_the_original_dies_mid_sample() {
        use crate::discovery::caller_registry::read_exe_identity;
        use crate::process::{PidPin, process_start_time};
        // Death inside the sample window, modelled deterministically:
        // the original stays alive through the pre-read poll, then a
        // one-shot hook kills and reaps it before the numeric `/proc`
        // reads, which are redirected to a live same-exe same-tick
        // replacement. Every numeric comparison passes, so only the
        // post-validation liveness poll refuses the label. Births share
        // a clock tick when both forks land inside one 10 ms window, so
        // spawn the pair back to back and retry the pair (never one
        // side: a later fork ticks later) until the start times match.
        let mut pair = None;
        for _ in 0..100 {
            let (mut first, first_pid, first_script, _) =
                spawn_python_sleeper_stemmed("midsample-orig");
            let (mut second, second_pid, second_script, second_name) =
                spawn_python_sleeper_stemmed("midsample-repl");
            let first_start = process_start_time(first_pid).expect("original start time");
            let second_start = process_start_time(second_pid).expect("replacement start time");
            if first_start == second_start {
                pair = Some((
                    first,
                    first_pid,
                    first_script,
                    second,
                    second_pid,
                    second_script,
                    second_name,
                ));
                break;
            }
            first.kill().ok();
            let _ = first.wait();
            second.kill().ok();
            let _ = second.wait();
            std::fs::remove_file(&first_script).ok();
            std::fs::remove_file(&second_script).ok();
        }
        let (
            mut original,
            original_pid,
            original_script,
            mut replacement,
            replacement_pid,
            replacement_script,
            replacement_name,
        ) = pair.expect("a same-tick original/replacement pair");
        let original_exe = read_exe_identity(original_pid).expect("original exe identity");
        let admitted = process_start_time(original_pid).expect("original start time");
        let pin = PidPin::open(original_pid).expect("original pin");
        assert!(
            pin.pidfd().is_ok(),
            "this host must grant pidfds for the sampler twins"
        );
        // Healthy control: the live original keeps its argv hint.
        let control = sample_for_pid(original_pid, Some(&original_exe), Some(admitted), &pin)
            .expect("the live original keeps its argv hint");
        assert_eq!(control.source, AppHintSource::Argv);
        // The reuse model needs identical exe identities and a
        // replacement whose own reads yield a hint, so a `None`
        // below comes from the original's death, not unreadable or
        // unparsed facts.
        let replacement_exe = read_exe_identity(replacement_pid).expect("replacement exe");
        assert_eq!(
            replacement_exe, original_exe,
            "the reuse model needs identical exe identities"
        );
        let replacement_pin = PidPin::open(replacement_pid).expect("replacement pin");
        let replacement_hint = sample_for_pid(
            replacement_pid,
            Some(&replacement_exe),
            Some(admitted),
            &replacement_pin,
        )
        .expect("the replacement reads yield a hint under their own admission");
        assert_eq!(replacement_hint.value, replacement_name);
        // The original is alive at the pre-read poll: the sampler must
        // pass that poll live and refuse only at the post-validation
        // poll, after the hook kills and reaps the original.
        assert!(
            pin.still_the_same(),
            "the original must be alive at the pre-read poll"
        );
        let mut hook_runs = 0u32;
        assert_eq!(
            sample_for_pid_with_proc_hook(
                original_pid,
                Some(&original_exe),
                Some(admitted),
                &pin,
                replacement_pid,
                || {
                    original.kill().ok();
                    let _ = original.wait();
                    hook_runs += 1;
                },
            ),
            None,
            "an original that dies mid-sample must refuse numeric reads even when a same-exe \
             same-tick replacement passes every numeric comparison"
        );
        assert_eq!(
            hook_runs, 1,
            "the mid-sample hook runs once, after the pre-read poll"
        );
        assert!(
            !pin.still_the_same(),
            "the reaped original's pidfd must poll ready"
        );
        replacement.kill().ok();
        let _ = replacement.wait();
        std::fs::remove_file(&original_script).ok();
        std::fs::remove_file(&replacement_script).ok();
    }

    #[test]
    fn sampler_refuses_a_changed_executable_identity() {
        use crate::discovery::caller_registry::read_exe_identity;
        use crate::process::{PidPin, process_start_time};
        // The eligible runtime keeps its hint (control); the same
        // sampler with only the exe inode changed — runtime path and
        // admitted tick kept — drops it at the exe-identity fence.
        let (mut child, pid, script, script_name) = spawn_python_sleeper_stemmed("exe-fence");
        let exe = read_exe_identity(pid).expect("child exe identity");
        let admitted = process_start_time(pid).expect("child start time");
        let pin = PidPin::open(pid).expect("child pin");
        assert!(
            pin.pidfd().is_ok(),
            "this host must grant pidfds for the sampler twins"
        );
        let hint = sample_for_pid(pid, Some(&exe), Some(admitted), &pin)
            .expect("the admitted runtime keeps its argv hint");
        assert_eq!(hint.value, script_name);
        assert_eq!(hint.source, AppHintSource::Argv);
        let mut changed = exe.clone();
        changed.ino = changed.ino.wrapping_add(1);
        assert_eq!(
            sample_for_pid(pid, Some(&changed), Some(admitted), &pin),
            None,
            "a changed exe identity drops the hint"
        );
        child.kill().ok();
        let _ = child.wait();
        std::fs::remove_file(&script).ok();
    }

    #[test]
    fn sampler_needs_an_exe_and_a_matching_identity() {
        use crate::discovery::caller_registry::read_exe_identity;
        use crate::process::{PidPin, process_start_time};
        let pid = std::process::id();
        let admitted = process_start_time(pid).ok();
        let pin = PidPin::open(pid).expect("own pin");
        assert_eq!(sample_for_pid(pid, None, admitted, &pin), None);
        let mut exe = read_exe_identity(pid).expect("own exe identity");
        exe.ino = exe.ino.wrapping_add(1);
        assert_eq!(
            sample_for_pid(pid, Some(&exe), admitted, &pin),
            None,
            "a changed identity drops the hint"
        );
        let exe = read_exe_identity(pid).expect("own exe identity");
        let cgroup = read_cgroup_path(format!("/proc/{pid}/cgroup")).ok();
        assert_eq!(
            sample_for_pid(pid, Some(&exe), admitted, &pin),
            app_hint_for(exe.path.as_deref(), None, None, cgroup.as_deref()),
            "a non-interpreter test binary samples nothing at all"
        );
    }
