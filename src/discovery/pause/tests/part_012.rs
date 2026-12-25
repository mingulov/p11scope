
    /// A child that loads and unloads a library forty times, 200 ms apart,
    /// then exits 0. Every load runs the dynamic loader's hook, so it keeps
    /// meeting the pause; it finishes only if nothing leaves it stopped.
    const LOADER_LOOP: &str = r#"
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
"#;

    /// A child that loads the provider `PROVIDER` after two seconds and calls
    /// its C_GetInfo every 50 ms, a hundred times more after the function
    /// carries a hook, which it sees in its own code. So a slow machine makes
    /// it call longer, not run past the hook. It writes one line for each
    /// call: the function's place in the provider file, and the times just
    /// before and just after the call.
    const LATE_PROVIDER: &str = r#"
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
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
int main(void) {
    FILE *ledger = fopen(LEDGER, "w");
    if (!ledger) return 2;
    sleep(2);
    void *lib = dlopen(PROVIDER, RTLD_NOW);
    if (!lib) return 3;
    unsigned long (*get)(void ***) = dlsym(lib, "C_GetFunctionList");
    void **table;
    if (!get) return 4;
    unsigned long at = file_offset(get);
    unsigned long long before = now();
    if (get(&table)) return 4;
    fprintf(ledger, "%lu %llu %llu\n", at, before, now());
    char info[256];
    unsigned char *code = table[3], unhooked[8];
    at = file_offset(code);
    memcpy(unhooked, code, sizeof unhooked);
    int hooked = 0;
    for (int calls = 0, more = 0; more < 100; calls++) {
        if (calls == 900) return 5;
        hooked |= code[0] == 0xcc || memcmp(unhooked, code, sizeof unhooked) != 0;
        more += hooked;
        before = now();
        ((unsigned long (*)(void *))code)(info);
        fprintf(ledger, "%lu %llu %llu\n", at, before, now());
        usleep(50000);
    }
    return fclose(ledger) ? 2 : 0;
}
"#;

    /// Judges the report of a [`LATE_PROVIDER`] run by the child's own list of
    /// calls. A user can expect that every call that began after its function
    /// was hooked is shown, and that every other call, also one made while the
    /// hook came, lies in a time the report names as not observed, so that
    /// shown and missed calls together are all calls.
    fn assert_calls_after_the_hook_are_shown(cell: &str, document: &serde_json::Value) {
        let ledger = std::fs::read_to_string(child_list(cell)).unwrap();
        let made: Vec<[u64; 3]> = ledger
            .lines()
            .map(|line| {
                let fields: Vec<_> = line.split(' ').map(|field| field.parse().unwrap()).collect();
                fields.try_into().expect("place, before, after")
            })
            .collect();
        let modules = document["evidence"]["discovery"].as_array().expect("modules");
        let module = modules
            .iter()
            .find(|module| module["path"].as_str().is_some_and(|path| path.contains("libsofthsm2")))
            .expect("the provider's row");
        let points = module["first_attach_points"].as_array().expect("the hooks' times");
        let windows = module["unobserved_windows"].as_array().expect("the unobserved times");
        let named = |at: u64| {
            windows.iter().any(|window| {
                window["start_ns"].as_u64().unwrap() <= at && at <= window["end_ns"].as_u64().unwrap()
            })
        };
        let (mut after, mut across, mut missed) = (0, 0, 0);
        for &[place, before, returned] in &made {
            let hook = points
                .iter()
                .find(|point| point["file_offset"].as_u64() == Some(place))
                .map(|point| {
                    (
                        point["began_ns"].as_u64().expect("the hook's begin"),
                        point["attached_ns"].as_u64().expect("the hook's end"),
                    )
                });
            if hook.is_some_and(|(_, attached)| before > attached) {
                after += 1;
                continue;
            }
            assert!(named(before), "{cell}: a call at {before} may be missing and is not named: {windows:?}");
            if hook.is_some_and(|(began, _)| returned > began) {
                // The hook came during this call or right before it.
                across += 1;
            } else {
                missed += 1;
            }
        }
        let shown = wrapper_total_calls(document);
        eprintln!(
            "{cell}: {} calls made, {shown} shown, {missed} before the hook, {across} while it came",
            made.len()
        );
        assert!(after >= 99, "{cell}: the child called on after the hook: {after}");
        assert!(
            (after..=after + across).contains(&shown),
            "{cell}: {shown} shown of {after} calls after the hook and {across} while it came"
        );
    }

    /// The file the child lists its calls in. Under sudo the child runs as
    /// the invoking user, who cannot enter the runner's own folder; the runner
    /// names one that this user can.
    fn child_list(cell: &str) -> std::path::PathBuf {
        std::env::var_os("CARGO_TARGET_TMPDIR")
            .map_or_else(std::env::temp_dir, Into::into)
            .join(format!("pause-calls-{cell}-{}", std::process::id()))
    }

    fn build_child(cell: &str, dir: &std::path::Path, source: &str) -> std::path::PathBuf {
        build_child_of(cell, dir, source, wrapper_softhsm_lib().as_ref())
    }

    /// The child program of `source`, with `provider` as its PROVIDER.
    fn build_child_of(
        cell: &str,
        dir: &std::path::Path,
        source: &str,
        provider: &std::path::Path,
    ) -> std::path::PathBuf {
        let file = dir.join("child.c");
        let program = dir.join("child");
        std::fs::write(&file, source).unwrap();
        let ledger = child_list(cell);
        std::fs::write(&ledger, "").unwrap();
        std::fs::set_permissions(&ledger, std::os::unix::fs::PermissionsExt::from_mode(0o666))
            .unwrap();
        let built = std::process::Command::new("cc")
            .args(["-O1", "-o"])
            .arg(&program)
            .arg(format!("-DPROVIDER=\"{}\"", provider.display()))
            .arg(format!("-DLEDGER=\"{}\"", ledger.display()))
            .arg(&file)
            .arg("-ldl")
            .status()
            .expect("cc runs");
        assert!(built.success());
        program
    }

    /// `run --pause auto` over a child built from `source`. The duration is
    /// far past the child's end: a child left stopped reaches it still
    /// running. `prepare` runs under the signal guard, and what it returns
    /// lives as long as the run.
    fn run_child<T>(
        cell: &str,
        source: &str,
        prepare: impl FnOnce() -> T,
    ) -> (T, crate::run::OwnedRunOutcome, serde_json::Value) {
        let _signal_guard = crate::run::ActualSignalTestGuard::hold();
        let dir = wrapper_work_dir(cell);
        let program = build_child(cell, &dir, source);
        let mut prepared = None;
        let (outcome, document) = run_prepared(&dir, program, || prepared = Some(prepare()));
        (prepared.expect("prepared before the run"), outcome, document)
    }

    fn run_built(
        dir: &std::path::Path,
        program: std::path::PathBuf,
    ) -> (crate::run::OwnedRunOutcome, serde_json::Value) {
        run_prepared(dir, program, || ())
    }

    fn run_prepared(
        dir: &std::path::Path,
        program: std::path::PathBuf,
        prepare: impl FnOnce(),
    ) -> (crate::run::OwnedRunOutcome, serde_json::Value) {
        let report = dir.join("report.json");
        let argv: Vec<std::ffi::OsString> = vec![
            "run".into(),
            "--duration".into(),
            "60s".into(),
            "-o".into(),
            report.clone().into(),
            "--".into(),
            program.into(),
        ];
        let crate::cli::Command::Run(args) = crate::cli::parse(argv).expect("the run parses")
        else {
            panic!("expected an owned run");
        };
        assert_eq!(args.pause, PausePolicy::Auto);
        prepare();
        let outcome = crate::run::run_owned(&args).expect("the race never ends the capture");
        assert_eq!(
            outcome.child_exit_code,
            Some(0),
            "the child ran to its own end"
        );
        let text = std::fs::read_to_string(&report).expect("report exists");
        let document = serde_json::from_str(&text).expect("valid JSON");
        (outcome, document)
    }

    /// The loop with one map step raced by a real hook.
    fn raced_run(cell: &str, point: cell::race::Point) -> crate::run::OwnedRunOutcome {
        let ((), outcome, _) = run_child(cell, LOADER_LOOP, || cell::race::hold(point));
        assert_eq!(cell::race::wins(), 1, "a real hook won inside the held step");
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
                .all(|skip| !crate::render::PAUSE_STOP_DOUBT_REASONS.contains(&&*skip.reason)),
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
                    && skip.reason == crate::render::PAUSE_STOP_DOUBT_SEEN_REASON)
                .count(),
            1,
            "{:?}",
            evidence.skipped
        );
    }

    /// Holds one SIGSTOP of the loop inside the kernel for 900 ms, between the
    /// hook's exchange and the signal: a kprobe on `group_send_sig_info`, which
    /// `bpf_send_signal` calls from another source file, so no compiler can
    /// inline it (`do_send_sig_info` below it is inlined in some kernels, and
    /// a probe there never runs). Only signal 19 sent by an owned child is held:
    /// the child is executed by descriptor, so its name is that number.
    struct LateStop {
        counter: std::os::fd::OwnedFd,
        _program: std::os::fd::OwnedFd,
        _event: std::os::fd::OwnedFd,
    }

    impl LateStop {
        const HOLD_NS: i32 = 900_000_000;
        /// The first stop comes with the exec, before the capture loop runs;
        /// by the fourth the loop answers a win within a tick.
        const HELD_STOP: i32 = 4;
        /// One pass copies this much inside the map value, which is what takes
        /// the time. The verifier accepts at most 8192 passes; together these
        /// can take several seconds, and the clock ends them at `HOLD_NS`.
        const COPY: i32 = 4_000_000;
        const PASSES: i32 = 8_000;

        fn owned(result: i64, step: &str) -> std::os::fd::OwnedFd {
            use std::os::fd::FromRawFd as _;
            assert!(result >= 0, "{step}: {}", std::io::Error::last_os_error());
            // SAFETY: the call returned a new descriptor nobody else owns.
            unsafe { std::os::fd::OwnedFd::from_raw_fd(result as i32) }
        }

        fn bpf(command: i32, attr: &mut [u64; 16]) -> i64 {
            // SAFETY: `attr` is a live, zero-padded bpf_attr whose pointers
            // stay valid for the call.
            unsafe {
                libc::syscall(
                    libc::SYS_bpf,
                    command,
                    attr.as_mut_ptr(),
                    std::mem::size_of_val(attr),
                )
            }
        }

        fn install() -> Self {
            use std::os::fd::AsRawFd as _;
            let u32s = |low: u32, high: u32| u64::from(low) | (u64::from(high) << 32);
            let insn = |code: u8, dst: u8, src: u8, off: i16, imm: i32| {
                u64::from(code)
                    | (u64::from(dst | (src << 4)) << 8)
                    | (u64::from(off as u16) << 16)
                    | (u64::from(imm as u32) << 32)
            };
            // BPF_MAP_CREATE: one array entry, a hit counter and the copy area.
            let mut attr = [0u64; 16];
            attr[0] = u32s(2, 4);
            attr[1] = u32s(Self::COPY as u32 + 8, 1);
            let counter = Self::owned(Self::bpf(0, &mut attr), "delay map");
            let program = [
                insn(0x61, 1, 1, 112, 0), // r1 = (u32) regs->di, the signal
                insn(0x55, 1, 0, 32, 19), // not SIGSTOP: out
                insn(0xbf, 1, 10, 0, 0),
                insn(0x07, 1, 0, 0, -16),
                insn(0xb7, 2, 0, 0, 16),
                insn(0x85, 0, 0, 0, 16), // get_current_comm(fp - 16, 16)
                insn(0x71, 1, 10, -16, 0),
                insn(0x07, 1, 0, 0, -48),
                insn(0x25, 1, 0, 25, 9), // the name starts with no digit: out
                insn(0x62, 10, 0, -4, 0),
                insn(0x18, 1, 1, 0, counter.as_raw_fd()),
                0,
                insn(0xbf, 2, 10, 0, 0),
                insn(0x07, 2, 0, 0, -4),
                insn(0x85, 0, 0, 0, 1),  // map_lookup_elem
                insn(0x15, 0, 0, 18, 0), // no value: out
                insn(0xbf, 7, 0, 0, 0),
                insn(0xb7, 1, 0, 0, 1),
                insn(0xdb, 7, 1, 0, 0),  // hits += 1
                insn(0x79, 1, 7, 0, 0),
                insn(0xa5, 1, 0, 13, Self::HELD_STOP), // an earlier stop: out
                insn(0x85, 0, 0, 0, 5),                // ktime_get_ns
                insn(0xbf, 8, 0, 0, 0),
                insn(0x07, 8, 0, 0, Self::HOLD_NS),
                insn(0xb7, 9, 0, 0, Self::PASSES),
                insn(0xbf, 1, 7, 0, 0), // pass:
                insn(0x07, 1, 0, 0, 8),
                insn(0xb7, 2, 0, 0, Self::COPY),
                insn(0xbf, 3, 1, 0, 0),
                insn(0x85, 0, 0, 0, 113), // probe_read_kernel
                insn(0x85, 0, 0, 0, 5),
                insn(0x3d, 0, 8, 2, 0), // held long enough: out
                insn(0x17, 9, 0, 0, 1),
                insn(0x55, 9, 0, -9, 0),
                insn(0xb7, 0, 0, 0, 0), // out:
                insn(0x95, 0, 0, 0, 0),
            ];
            // BPF_PROG_LOAD of a kprobe program.
            let mut attr = [0u64; 16];
            attr[0] = u32s(2, program.len() as u32);
            attr[1] = program.as_ptr() as u64;
            attr[2] = c"GPL".as_ptr() as u64;
            let program = Self::owned(Self::bpf(5, &mut attr), "delay program");
            let kind: u32 = std::fs::read_to_string("/sys/bus/event_source/devices/kprobe/type")
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            // perf_event_attr: type and size, then the probed symbol (config1).
            let mut attr = [0u64; 16];
            attr[0] = u32s(kind, 128);
            attr[2] = 1;
            attr[7] = c"group_send_sig_info".as_ptr() as u64;
            // SAFETY: a live perf_event_attr; the probe fires on every CPU.
            let event = unsafe {
                libc::syscall(libc::SYS_perf_event_open, attr.as_ptr(), -1, 0, -1, 8)
            };
            let event = Self::owned(event, "delay probe");
            for (request, value) in [
                (0x4004_2408u64, program.as_raw_fd()), // PERF_EVENT_IOC_SET_BPF
                (0x2400, 0),                           // PERF_EVENT_IOC_ENABLE
            ] {
                // SAFETY: both requests take an integer argument.
                let done = unsafe { libc::ioctl(event.as_raw_fd(), request as libc::Ioctl, value) };
                assert_eq!(done, 0, "{}", std::io::Error::last_os_error());
            }
            Self {
                counter,
                _program: program,
                _event: event,
            }
        }

        fn hits(&self) -> u64 {
            use std::os::fd::AsRawFd as _;
            let key = 0u32;
            let mut value = vec![0u64; Self::COPY as usize / 8 + 1];
            let mut attr = [0u64; 16];
            attr[0] = self.counter.as_raw_fd() as u64;
            attr[1] = std::ptr::from_ref(&key) as u64;
            attr[2] = value.as_mut_ptr() as u64;
            assert_eq!(Self::bpf(1, &mut attr), 0, "delay counter");
            value[0]
        }
    }

    /// A real hook wins the key and sends its stop only 900 ms later, after
    /// the cycle has given up on its record (500 ms). The release waits for
    /// that hook. It used to resume the child first, and the late stop then
    /// held it until the capture ended.
    #[test]
    #[ignore = "privileged: a real loader hook sends its stop after the pause cycle gave up, and the child still runs on (root, BPF, kprobe, cc)"]
    fn privileged_pause_late_stop_is_released_lp64() {
        let (late, outcome, _) = run_child("late-stop", LOADER_LOOP, LateStop::install);
        let held = LateStop::HELD_STOP as u64;
        assert_eq!(late.hits(), held, "the last stop was held in the kernel");
        let evidence = &outcome.evidence;
        assert_eq!(evidence.pause, "partial");
        assert_eq!(evidence.pause_partial, 1);
        assert_eq!(evidence.pause_confirmed, held - 1);
    }

    /// The pause key is gone before the child loads its provider. The capture
    /// goes on without the pause: ordinary discovery finds the provider at its
    /// load and shows the calls that follow.
    #[test]
    #[ignore = "privileged: the pause key is lost before a provider loads, and its calls are still shown (root, BPF, SoftHSM, cc)"]
    fn privileged_pause_lost_key_still_shows_a_later_provider_lp64() {
        let ((), outcome, document) = run_child("lost-key", LATE_PROVIDER, || {
            cell::race::hold(cell::race::Point::Lost)
        });
        assert!(!cell::race::loses_key(), "the armed key was deleted");
        assert_eq!(outcome.evidence.pause, "partial");
        assert_eq!(outcome.evidence.pause_partial, 1);
        assert_calls_after_the_hook_are_shown("lost-key", &document);
    }

    /// The first pause cycle runs out before its record is handled. The pause
    /// is given up for good, and discovery still finds the provider the child
    /// loads later and shows its calls.
    #[test]
    #[ignore = "privileged: the first pause cycle runs out before a provider loads, and its calls are still shown (root, BPF, SoftHSM, cc)"]
    fn privileged_pause_late_first_cycle_still_shows_a_later_provider_lp64() {
        let ((), outcome, document) = run_child("late-cycle", LATE_PROVIDER, || {
            cell::race::hold(cell::race::Point::Late)
        });
        assert!(!cell::race::is_held(), "the first cycle ran out");
        assert_eq!(outcome.evidence.pause, "partial");
        assert_eq!(outcome.evidence.pause_partial, 1);
        assert_calls_after_the_hook_are_shown("late-cycle", &document);
    }

    /// The first cycle runs out, and the child loads its provider after the
    /// last scan but before the loader hook is back. Neither of the two sees
    /// that load; the scan after the arm does.
    #[test]
    #[ignore = "privileged: a provider loaded before the loader hook returns, and its calls are still shown (root, BPF, SoftHSM, cc)"]
    fn privileged_pause_provider_loaded_before_the_hook_returns_is_shown_lp64() {
        let ((), outcome, document) = run_child("late-hook", LATE_PROVIDER, || {
            cell::race::hold(cell::race::Point::LateHook)
        });
        assert!(
            !cell::race::is_held() && !cell::race::hook_waits(),
            "the hook came back late"
        );
        assert_eq!(outcome.evidence.pause, "partial");
        assert_calls_after_the_hook_are_shown("late-hook", &document);
    }
