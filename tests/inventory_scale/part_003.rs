
/// Premise for the failing signal-request branch: the unallocatable
/// probe refuses with the kernel's own `-1/ESRCH`.
fn assert_unallocatable_probe_refuses() {
    let premise = unsafe { libc::kill(UNALLOCATABLE_PROBE_PID, 0) };
    assert_eq!(premise, -1, "an unallocatable pid refuses signals");
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH),
        "an unallocatable pid fails with ESRCH"
    );
}

/// Condition driver for the churn test: tails the observer's `--event-log`
/// while it runs, births churn-C when the first pass publishes, and kills
/// the anchor plus churn-A once churn-A's admission publishes. No fixed
/// sleeps: the birth and the kill land right after the publishing pass,
/// whatever the host's pass cadence (under overrun the next pass is due
/// at once, and the deaths are observed either as absent-from-enumeration
/// or dead-at-scan-time). Infallible by construction: a missed signal
/// surfaces as a loud document assertion below, never as a pump panic.
struct ChurnCondition {
    ready: PathBuf,
    events: PathBuf,
    birth_fifo: PathBuf,
    driver_exe: String,
    offset: u64,
    pending: String,
    anchor: Option<u32>,
    churn_a: Option<u32>,
    churn_b: Option<u32>,
    spawner: Option<u32>,
    churn_c: Option<u32>,
    admitted: BTreeSet<u32>,
    exited: BTreeSet<u32>,
    killed: bool,
    kill_signalled: bool,
    kill_baseline_exited: BTreeSet<u32>,
    signal_outcome: Option<bool>,
    signal_shim: Option<SignalShim>,
    signal_requests: Vec<(u32, libc::c_int)>,
    birth_fired: bool,
    last_pass: Option<u64>,
    kill_admitting_pass: Option<u64>,
    exit_observing_pass: Option<u64>,
    file_id: Option<(u64, u64)>,
    stop_requested: bool,
    rotated: bool,
}

impl ChurnCondition {
    fn pump(&mut self) {
        if self.anchor.is_none() {
            // Ready files exist before the observer execs (the helper
            // ready-gates every fixture), so all three are pass-0
            // baseline; a torn early read retries next tick.
            let anchor = try_ready_pid(&self.ready.join("anchor.ready"));
            let churn_a = try_ready_pid(&self.ready.join("churn-a.ready"));
            let churn_b = try_ready_pid(&self.ready.join("churn-b.ready"));
            if anchor.is_none() || churn_a.is_none() || churn_b.is_none() {
                return;
            }
            self.anchor = anchor;
            self.churn_a = churn_a;
            self.churn_b = churn_b;
        }
        // The spawner pid file is pre-exec too, but it gates nothing:
        // churn-C's own pid covers the guard once born, and a missing
        // file fails loudly below instead of stalling the baseline.
        if self.spawner.is_none() {
            self.spawner = try_ready_pid(&self.ready.join("spawner.pid"));
        }
        // Churn-C is born mid-run, after the first published pass, so
        // its ready file appears on a later tick; a torn read retries.
        if self.churn_c.is_none() {
            self.churn_c = try_ready_pid(&self.ready.join("churn-c.ready"));
        }
        let mut file = match std::fs::File::open(&self.events) {
            Ok(file) => file,
            Err(_) => return,
        };
        // Rotation tripwire: the run disables rotation (wide threshold), so
        // a replaced file (device/inode change) or a shrink below the
        // consumed offset means the tail lost markers and must fail loudly
        // below instead of evaluating guards on a partial stream. Nothing
        // else replaces or truncates this file. The length check alone
        // misses a rename whose regrown file already reaches the offset.
        let meta = match file.metadata() {
            Ok(meta) => meta,
            Err(_) => return,
        };
        let id = (meta.dev(), meta.ino());
        match self.file_id {
            Some(known) if known != id => {
                self.rotated = true;
                return;
            }
            Some(_) => {}
            None => self.file_id = Some(id),
        }
        if meta.len() < self.offset {
            self.rotated = true;
            return;
        }
        if file.seek(std::io::SeekFrom::Start(self.offset)).is_err() {
            return;
        }
        let mut fresh = String::new();
        if file.read_to_string(&mut fresh).is_err() {
            return;
        }
        self.offset += fresh.len() as u64;
        self.pending.push_str(&fresh);
        // Snapshot before draining, for the pre-seeded fallback below
        // only: streamed churn-A admissions resolve their admitting pass
        // at row time in the admitted handler, from the most recent
        // preceding ordinary marker. Only an admission that bypassed
        // event lines (a twin pre-seeding `admitted` directly) still
        // derives one past this snapshot.
        let pass_before_tick = self.last_pass;
        // Complete lines only: the observer may be mid-write, and files
        // flush per line, so a newline-terminated line parses whole.
        while let Some(end) = self.pending.find('\n') {
            let line: String = self.pending.drain(..=end).collect();
            self.handle_event_line(&line);
        }
        if !self.killed && self.churn_a.is_some_and(|a| self.admitted.contains(&a)) {
            // Latched once the condition fires, even when a pid check
            // refuses the kill below: a reused pid must never be
            // signalled on a later tick, and the document assertions
            // below stay loud about the missed kill.
            self.killed = true;
            if self.kill_admitting_pass.is_none() {
                // Fallback when the admission bypassed event lines (a
                // twin pre-seeding `admitted` directly): one past the
                // last marker seen before this tick. The row-time
                // resolution in the admitted handler already covered
                // every streamed admission.
                self.kill_admitting_pass = Some(
                    pass_before_tick
                        .map(|pass| pass.saturating_add(1))
                        .unwrap_or(0),
                );
            }
            // Eligibility for the progress stop needs successful
            // requests for BOTH fixtures, not just the attempt above.
            // The scripted path injects the outcome so twins stay
            // deterministic over dead pids; the live path checks the
            // fixture identity it already holds and issues both
            // requests through the per-request seam (twins inject
            // per-request outcomes through that same seam).
            let signalled = match self.signal_outcome {
                Some(outcome) => outcome,
                None => {
                    if let (Some(churn_a), Some(anchor)) = (self.churn_a, self.anchor)
                        && pid_is_driver(churn_a, &self.driver_exe)
                        && pid_is_driver(anchor, &self.driver_exe)
                    {
                        // Both requests run even when the first fails: a
                        // fixture can exit between the identity check above
                        // and its syscall, and the survivor's request must
                        // still go out. Eligibility needs both to succeed.
                        let churn_a_rc = self.request_signal(churn_a);
                        let anchor_rc = self.request_signal(anchor);
                        churn_a_rc == 0 && anchor_rc == 0
                    } else {
                        false
                    }
                }
            };
            if signalled {
                self.kill_signalled = true;
                // Refuse every death already consumed before these
                // requests: only post-request observations committed by
                // a later ordinary marker can satisfy the stop.
                self.kill_baseline_exited = self.exited.clone();
            }
        }
    }

    /// Progress stop: the kill was attempted AND successfully requested
    /// for both fixtures, a nonterminal pass past the admitting pass
    /// committed both post-request exit observations, and churn-C's
    /// birth is visible. A later pass alone proves nothing: a
    /// descheduled pump can consume pre-kill markers in one tick, a pass
    /// published after the kill request may have scanned before the
    /// signals landed, and fixtures can exit independently while a batch
    /// is buffered. The run then ends on progress instead of the wall
    /// clock; the `--duration` backstop only bounds a stalled observer.
    /// Waiting for churn-C's ready file too keeps an early stop from
    /// racing its birth: the birth trigger fired at the first pass, so by
    /// a later pass the spawner has had a full pass to fork it, and any
    /// residual lag just runs one more pass.
    fn settled_for_stop(&self) -> bool {
        self.killed
            && self.kill_signalled
            && self.churn_c.is_some()
            && matches!(
                (self.kill_admitting_pass, self.exit_observing_pass),
                (Some(admitting), Some(observing)) if observing > admitting
            )
    }

    /// One signal request, returning the raw `kill(2)` status (`0` on
    /// success). Every request is logged in order, including failures:
    /// a failing first request must not skip the second fixture.
    fn request_signal(&mut self, pid: u32) -> libc::c_int {
        let rc = match self.signal_shim {
            Some(shim) if Some(pid) == shim.fail_pid => unsafe {
                // The kernel's own result for an unallocatable pid:
                // -1/ESRCH, never delivered.
                libc::kill(UNALLOCATABLE_PROBE_PID, 0)
            },
            Some(_) => unsafe {
                // Non-delivering existence probe: 0 while the fixture lives.
                libc::kill(pid as i32, 0)
            },
            None => unsafe { libc::kill(pid as i32, libc::SIGTERM) },
        };
        self.signal_requests.push((pid, rc));
        rc
    }

    fn handle_pass_marker(&mut self, payload: &Value) {
        // The mid-run birth trigger: the first published pass, whatever
        // its number, wakes the FIFO-blocked spawner exactly once. The
        // FIFO opens O_RDWR so it never blocks; a failed write still
        // latches, and the churn-C asserts below stay loud about it.
        if !self.birth_fired {
            self.birth_fired = true;
            let _ = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.birth_fifo)
                .and_then(|mut fifo| {
                    use std::io::Write as _;
                    fifo.write_all(b"x\n")
                });
        }
        // Only real passes count for the kill-cadence guard: the stop
        // commit's marker reuses the last pass number and scans nothing.
        let terminal = payload.get("final").and_then(Value::as_bool) == Some(true);
        if !terminal && let Some(pass) = payload.get("pass").and_then(Value::as_u64) {
            self.last_pass = Some(self.last_pass.map_or(pass, |last| last.max(pass)));
            // Caller events precede their pass marker in the commit batch,
            // so both conditioned exits being present at marker time means
            // this pass carried them — but only once the kill was
            // successfully requested for both fixtures, and only for
            // deaths observed after those requests. A death already
            // consumed before the requests is refused, so the first
            // qualifying pass gates the stop.
            if self.kill_signalled
                && self.exit_observing_pass.is_none()
                && let (Some(anchor), Some(churn_a)) = (self.anchor, self.churn_a)
                && self.exited.contains(&anchor)
                && self.exited.contains(&churn_a)
                && !self.kill_baseline_exited.contains(&anchor)
                && !self.kill_baseline_exited.contains(&churn_a)
            {
                self.exit_observing_pass = Some(pass);
            }
        }
    }

    fn handle_event_line(&mut self, line: &str) {
        let event: Value = match serde_json::from_str(line) {
            Ok(event) => event,
            Err(_) => return,
        };
        if event["kind"] == "pass_committed" {
            self.handle_pass_marker(&event["event"]);
            return;
        }
        if event["kind"] != "caller_event" {
            return;
        }
        let payload = &event["event"];
        let pid = payload["identity_context"]["caller"]["pid"]
            .as_u64()
            .and_then(|pid| u32::try_from(pid).ok());
        // Attribute by pid plus the fixture executable: a reused pid
        // naming another program must not satisfy our conditions.
        let ours = payload["identity_context"]["caller"]["executable"]["path"]
            .as_str()
            .is_some_and(|path| path == self.driver_exe);
        if !ours {
            return;
        }
        match (payload["event"].as_str(), pid) {
            (Some("admitted"), Some(pid)) => {
                // Resolve the admitting pass at the churn-A admission
                // row, from the most recent preceding ordinary marker
                // (pass 0 when none seen yet). Admitted events precede
                // their pass marker in one sequential byte stream, so
                // this stays accurate when the first admitting row
                // follows other completed passes within one pump read.
                let first_churn_a = self.churn_a.is_some_and(|a| a == pid)
                    && !self.admitted.contains(&pid)
                    && self.kill_admitting_pass.is_none();
                self.admitted.insert(pid);
                if first_churn_a {
                    self.kill_admitting_pass = Some(
                        self.last_pass
                            .map(|pass| pass.saturating_add(1))
                            .unwrap_or(0),
                    );
                }
            }
            (Some("exited") | Some("retired"), Some(pid)) => {
                self.exited.insert(pid);
            }
            _ => {}
        }
    }
}

#[test]
fn churn_anchor_and_churners_settle_through_real_binary() {
    let _guard = serial_guard();
    let dir = tmp("inventory-churn-e2");
    let ready = dir.join("ready");
    let driver = gcc(
        &dir,
        "driver",
        &fixture_source("catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let prov = gcc(
        &dir,
        "is-churn.so",
        &matrix_source(),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    let out = dir.join("out.json");
    let scratch = trusted_scratch("inventory-churn-e2-events");
    let events = scratch.join("events.jsonl");
    let stderr_log = dir.join("stderr.log");
    // The run ends on progress (the conditioned kill plus a later pass
    // published past it), so the duration is a SLACK hang guard a healthy
    // run never waits out, not the bound the settlement needs.
    let hang = slack_secs(30);
    let duration = format!("{hang}s");
    let mut cmd = Command::new("sh");
    cmd.arg(fixture_source("inventory-churn-observe.sh"))
        .arg("--system")
        .args(["--json", "--duration"])
        .arg(duration)
        .args(["--max-scan-pids", "4096"])
        .args(system_capture_args())
        .arg("--event-log")
        .arg(&events)
        // No rotation (wide threshold): the condition pump tails this file
        // by byte offset while the run is live, and a rotation blinds it to
        // every later marker; past the retained files the evidence is even
        // deleted, which no pump could recover. Mid-run birth/kill triggers
        // need the complete stream; rotation itself is covered by its
        // dedicated cells.
        .args(["--event-rotate-bytes", "1024M"])
        .env("INV_DRIVER", &driver)
        .env("INV_PROV", &prov)
        .env("INV_READY", &ready)
        .env("INV_OUT", &out)
        .env("P11SCOPE_BIN", env!("CARGO_BIN_EXE_p11scope"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped());
    let mut condition = ChurnCondition {
        ready: ready.clone(),
        events: events.clone(),
        birth_fifo: ready.join("birth.fifo"),
        driver_exe: driver.to_string_lossy().into_owned(),
        offset: 0,
        pending: String::new(),
        anchor: None,
        churn_a: None,
        churn_b: None,
        spawner: None,
        churn_c: None,
        admitted: BTreeSet::new(),
        exited: BTreeSet::new(),
        killed: false,
        kill_signalled: false,
        kill_baseline_exited: BTreeSet::new(),
        signal_outcome: None,
        signal_shim: None,
        signal_requests: Vec::new(),
        birth_fired: false,
        last_pass: None,
        kill_admitting_pass: None,
        exit_observing_pass: None,
        file_id: None,
        stop_requested: false,
        rotated: false,
    };
    let (output, peak) = spawn_with_peak_pumping(&mut cmd, &stderr_log, &mut || {
        condition.pump();
        let stop = condition.settled_for_stop();
        if stop {
            condition.stop_requested = true;
        }
        stop
    });
    // Final tail: the last pass may have published between the final
    // pump tick and the child's exit.
    condition.pump();
    let guard = FixtureGuard {
        pids: [
            condition.anchor,
            condition.churn_a,
            condition.churn_b,
            condition.churn_c,
            condition.spawner,
        ]
        .into_iter()
        .flatten()
        .collect(),
    };
    let stderr = std::fs::read_to_string(&stderr_log).unwrap();
    assert!(
        output.status.success(),
        "churn observe failed: {:?} {stderr}",
        output.status,
    );
    assert!(output.stdout.is_empty());
    assert_stderr_honest(&stderr);
    // The run disables rotation; a shrink means the tail lost markers and
    // every guard below would evaluate a partial stream. This fires before
    // the pid expects so rotation is diagnosed as rotation, not as a
    // missing birth or a stuck guard.
    assert!(
        !condition.rotated,
        "event log rotated mid-run; the offset tail cannot see rotated markers"
    );
    let anchor_pid = condition.anchor.expect("helper readied the anchor");
    let churn_a_pid = condition.churn_a.expect("helper readied churn-A");
    let churn_b_pid = condition.churn_b.expect("helper readied churn-B");
    let churn_c_pid = condition
        .churn_c
        .expect("helper birthed churn-C after the first pass");
    let _spawner_pid = condition
        .spawner
        .expect("helper recorded the mid-run spawner");
    assert!(
        peak < OBSERVER_RSS_BOUND_BYTES,
        "observer peak RSS {peak} stays within {OBSERVER_RSS_BOUND_BYTES}"
    );
    let body = std::fs::read_to_string(&out).unwrap();
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["schema"], "p11scope/inventory/v1");
    // The conditioned kill lands after the admitting pass publishes, so
    // settlement needs that pass plus a later one observing the deaths.
    let passes = doc["observation"]["passes"].as_u64().unwrap();
    assert!(
        passes >= 2,
        "churn settlement needs an admitting pass plus a later pass observing the mid-run deaths; got {passes} published passes (hang guard {hang}s, progress stop requested: {})",
        condition.stop_requested
    );
    // Kill-cadence guard: the conditioned kill needs a pass AFTER the
    // admitting pass observing the deaths. `passes >= 2` alone does
    // not prove that when the kill fires on the final pass's publish.
    if let Some(admitting) = condition.kill_admitting_pass {
        let last = condition
            .last_pass
            .expect("pass markers published for completed passes");
        assert!(
            last > admitting,
            "conditioned kill landed on pass {admitting}'s publish but no later pass published (last pass {last}, progress stop requested: {}, exit-observing pass: {:?}); the mid-run deaths need a pass after the admitting pass",
            condition.stop_requested,
            condition.exit_observing_pass
        );
    }
    // The conditions fired mid-run: every baseline fixture admitted,
    // the two conditioned kills observed dead, the survivor never
    // exited. Churn-C (the mid-run birth) is asserted separately below.
    for (pid, name) in [
        (anchor_pid, "anchor"),
        (churn_a_pid, "churn-A"),
        (churn_b_pid, "churn-B"),
    ] {
        assert!(
            condition.admitted.contains(&pid),
            "{name} (pid {pid}) admitted mid-run"
        );
    }
    for (pid, name) in [(anchor_pid, "anchor"), (churn_a_pid, "churn-A")] {
        assert!(
            condition.exited.contains(&pid),
            "{name} (pid {pid}) exited after its conditioned kill (progress stop requested: {}, exit-observing pass: {:?})",
            condition.stop_requested,
            condition.exit_observing_pass
        );
    }
    assert!(
        !condition.exited.contains(&churn_b_pid),
        "churn-B (pid {churn_b_pid}) stays alive to run end"
    );
    // Terminal settlement over our pids: the survivor stays mapped
    // with one live incarnation; the killed two retire and fold into
    // departed_use with their exit state preserved.
    let incarnations = |pid: u32| {
        doc["callers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|caller| caller["pid"] == u64::from(pid))
            .collect::<Vec<_>>()
    };
    let folded = |pid: u32| {
        doc["modules"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|module| module["departed_use"]["identities"].as_array())
            .flat_map(|identities| identities.iter())
            .filter(|ident| ident["pid"] == u64::from(pid))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        incarnations(churn_b_pid).len(),
        1,
        "one churn-B incarnation"
    );
    for (pid, name) in [(anchor_pid, "anchor"), (churn_a_pid, "churn-A")] {
        assert!(
            incarnations(pid).is_empty(),
            "{name} (pid {pid}) retired and folded"
        );
        assert_eq!(folded(pid).len(), 1, "one folded {name} incarnation");
    }
    let anchor = folded(anchor_pid)[0];
    assert_eq!(anchor["lifecycle"], "exited");
    let churn_a = folded(churn_a_pid)[0];
    assert_eq!(churn_a["lifecycle"], "exited");
    let churn_b = incarnations(churn_b_pid)[0];
    assert_eq!(churn_b["lifecycle"], "mapped");
    assert_eq!(churn_b["retired"], false);
    // The mid-run birth: churn-C is forked after the first published
    // pass. When a later pass enumerates it, it is admitted mid-run and
    // settled mapped; when no pass ever enumerates it (the next pass
    // enumerates within milliseconds of the trigger under overrun), it
    // is alive at stop and the stop disclosure names its pid. Death
    // legs below cover a fixture that died first. Every leg is exact;
    // no leg passes vacuously. (A SIGKILLed harness orphans the spawner
    // the same way it orphans sleepers; every other exit path kills it
    // through the guard above, including assert panics.)
    let churn_c_incarnations = incarnations(churn_c_pid);
    let churn_c_alive = pid_is_driver(churn_c_pid, &condition.driver_exe);
    let churn_c_admitted = condition.admitted.contains(&churn_c_pid);
    if churn_c_alive && churn_c_admitted {
        assert!(
            !condition.exited.contains(&churn_c_pid),
            "churn-C (pid {churn_c_pid}) stays alive to run end"
        );
        assert_eq!(churn_c_incarnations.len(), 1, "one churn-C incarnation");
        let churn_c = churn_c_incarnations[0];
        assert_eq!(churn_c["lifecycle"], "mapped");
        assert_eq!(churn_c["retired"], false);
    } else if churn_c_alive {
        // Alive but never admitted: born after the last enumeration
        // that could see it, so the stop disclosure names it — the
        // never-scanned diff on scan capture, the pending-coverage gap
        // where exec hooks tracked it. Never a caller row, never
        // silent. (The pid lists bound at ten shown; churn-C's pid is
        // the smallest among missed births absent pid wrap or reuse —
        // pids allocate sequentially and missed births postdate the
        // last enumeration — so truncation cannot hide it behind
        // later starters.)
        assert!(
            churn_c_incarnations.is_empty(),
            "churn-C (pid {churn_c_pid}) never admitted and must leave no caller row"
        );
        let gaps = doc["gaps"].as_array().unwrap();
        let named = gaps.iter().any(|gap| {
            (gap["subject"] == "processes missed by the latest scan"
                || gap["subject"] == "discovery coverage ended before stop")
                && gap["reason"]
                    .as_str()
                    .is_some_and(|reason| gap_reason_names_pid(reason, churn_c_pid))
        });
        assert!(
            named,
            "churn-C (pid {churn_c_pid}) born mid-run but missed by the latest scan must be named by the stop disclosure"
        );
    } else if churn_c_admitted {
        // Died after admission: retired and folded, never silently
        // dropped.
        assert!(
            churn_c_incarnations.is_empty(),
            "churn-C (pid {churn_c_pid}) retired and folded"
        );
        let churn_c_folded = folded(churn_c_pid);
        assert_eq!(churn_c_folded.len(), 1, "one churn-C incarnation");
        let churn_c = churn_c_folded[0];
        assert_eq!(churn_c["lifecycle"], "exited");
        assert!(churn_c["lifecycle_reason"].is_string());
    } else {
        // Died before admission: never a caller row, counted in its
        // named gap — the short-lived aggregate once two passes miss
        // it, else the pending-coverage gap naming its pid. The
        // aggregate is count-only by product design and names no pid,
        // so that disjunct is attribution by elimination (dead plus
        // unadmitted plus the aggregate present), confounded by any
        // ambient short-lived program on the host. (Scan-only capture
        // has no exec hooks, so an unadmitted death there fails loudly
        // here instead of passing silently.)
        assert!(
            churn_c_incarnations.is_empty(),
            "churn-C (pid {churn_c_pid}) died unadmitted and must leave no caller row"
        );
        let gaps = doc["gaps"].as_array().unwrap();
        let counted = gaps.iter().any(|gap| {
            gap["subject"] == "short-lived processes never scanned"
                || (gap["subject"] == "discovery coverage ended before stop"
                    && gap["reason"]
                        .as_str()
                        .is_some_and(|reason| gap_reason_names_pid(reason, churn_c_pid)))
        });
        assert!(
            counted,
            "churn-C (pid {churn_c_pid}) died before admission and must be counted in its named gap"
        );
    }
    // Every observed caller is live or retired-with-reason, every owned
    // edge resolves.
    let our_pids: std::collections::HashSet<u64> =
        [anchor_pid, churn_a_pid, churn_b_pid, churn_c_pid]
            .into_iter()
            .map(u64::from)
            .collect();
    for caller in doc["callers"].as_array().unwrap() {
        if !our_pids.contains(&caller["pid"].as_u64().unwrap()) {
            continue;
        }
        let lifecycle = caller["lifecycle"].as_str().unwrap();
        if lifecycle == "mapped" {
            assert_eq!(caller["retired"], false);
        } else {
            assert_eq!(caller["retired"], true);
            assert!(caller["lifecycle_reason"].is_string());
        }
    }
    assert_settled_consistent(&doc);
    drop(guard);
    // The event stream served its conditions; failures above keep it.
    let _ = std::fs::remove_dir_all(&scratch);
}

// ---------------------------------------------------------------------------
// E2 twins: the kill-cadence guard's admitting-pass bookkeeping, scripted.
// ---------------------------------------------------------------------------
//
// The pump records the admitting pass as one past the last published
// marker, because caller events precede their pass marker in the commit
// batch. These twins pin that bookkeeping for both tick interleavings
// without running the observer: the whole batch landing in one tick (the
// marker is already processed when the kill check runs), and events and
// marker split across two ticks.

// Above PID_MAX_LIMIT (2^22): these pids can never be live, and the
// driver path exists nowhere, so `pid_is_driver` is doubly false and the
// scripted kill latch below can never signal anything.
const GUARD_ANCHOR: u32 = 4_190_305;
const GUARD_CHURN_A: u32 = 4_190_306;
const GUARD_CHURN_B: u32 = 4_190_307;
const GUARD_CHURN_C: u32 = 4_190_308;
const GUARD_DRIVER: &str = "/nonexistent/churn-guard-driver";

/// Scripted `ChurnCondition` over dead pids and a fake driver path: the
/// kill latch fires on the admitted event with a successful signal
/// outcome injected, but no signal is ever sent. Twins covering a
/// refused kill override `signal_outcome` with `Some(false)`.
fn scripted_churn_condition(dir: &Path) -> ChurnCondition {
    let ready = dir.join("ready");
    std::fs::create_dir_all(&ready).unwrap();
    for (name, pid) in [
        ("anchor.ready", GUARD_ANCHOR),
        ("churn-a.ready", GUARD_CHURN_A),
        ("churn-b.ready", GUARD_CHURN_B),
    ] {
        std::fs::write(ready.join(name), format!("READY {pid}\n")).unwrap();
    }
    ChurnCondition {
        ready,
        events: dir.join("events.jsonl"),
        birth_fifo: dir.join("birth.fifo"),
        driver_exe: GUARD_DRIVER.to_owned(),
        offset: 0,
        pending: String::new(),
        anchor: None,
        churn_a: None,
        churn_b: None,
        spawner: None,
        churn_c: None,
        admitted: BTreeSet::new(),
        exited: BTreeSet::new(),
        killed: false,
        kill_signalled: false,
        kill_baseline_exited: BTreeSet::new(),
        signal_outcome: Some(true),
        signal_shim: None,
        signal_requests: Vec::new(),
        birth_fired: false,
        last_pass: None,
        kill_admitting_pass: None,
        exit_observing_pass: None,
        file_id: None,
        stop_requested: false,
        rotated: false,
    }
}

fn guard_admitted_line(pid: u32) -> String {
    format!(
        "{{\"kind\":\"caller_event\",\"event\":{{\"event\":\"admitted\",\"identity_context\":{{\"caller\":{{\"pid\":{pid},\"executable\":{{\"path\":\"{GUARD_DRIVER}\"}}}}}}}}}}\n"
    )
}

fn guard_pass_marker_line(pass: u64) -> String {
    format!("{{\"kind\":\"pass_committed\",\"event\":{{\"pass\":{pass}}}}}\n")
}

fn guard_exit_line(pid: u32) -> String {
    format!(
        "{{\"kind\":\"caller_event\",\"event\":{{\"event\":\"exited\",\"identity_context\":{{\"caller\":{{\"pid\":{pid},\"executable\":{{\"path\":\"{GUARD_DRIVER}\"}}}}}}}}}}\n"
    )
}

fn guard_terminal_marker_line(pass: u64) -> String {
    // The native stop's commit, as emitted by the product: it commits
    // after the last pass, scans nothing, and reuses the last ordinary
    // pass number with `final` set.
    format!("{{\"kind\":\"pass_committed\",\"event\":{{\"pass\":{pass},\"final\":true}}}}\n")
}

#[test]
fn churn_kill_guard_records_admitting_pass_on_same_tick_batch() {
    // The whole commit batch lands in one pump tick: the admitted line
    // and its pass-0 marker are processed together, and the kill check
    // runs after. The admitting pass is 0, not one past the marker the
    // same tick already processed.
    let dir = tmp("inventory-churn-guard-same-tick");
    let mut condition = scripted_churn_condition(&dir);
    std::fs::write(
        &condition.events,
        format!(
            "{}{}",
            guard_admitted_line(GUARD_CHURN_A),
            guard_pass_marker_line(0)
        ),
    )
    .unwrap();
    condition.pump();
    assert!(condition.killed, "kill latch fires on churn-A admission");
    assert_eq!(condition.last_pass, Some(0));
    assert_eq!(
        condition.kill_admitting_pass,
        Some(0),
        "same-tick batch: churn-A admitted by pass 0, not one past its marker"
    );
}

#[test]
fn churn_kill_guard_records_admitting_pass_on_split_ticks() {
    // Twin: the admitted line lands one tick before its marker. The
    // admitting pass is still 0, and the marker tick must not move it.
    let dir = tmp("inventory-churn-guard-split-tick");
    let mut condition = scripted_churn_condition(&dir);
    std::fs::write(&condition.events, guard_admitted_line(GUARD_CHURN_A)).unwrap();
    condition.pump();
    assert!(condition.killed, "kill latch fires on churn-A admission");
    assert_eq!(condition.last_pass, None);
    assert_eq!(condition.kill_admitting_pass, Some(0));
    let mut later = std::fs::read_to_string(&condition.events).unwrap();
    later.push_str(&guard_pass_marker_line(0));
    std::fs::write(&condition.events, later).unwrap();
    condition.pump();
    assert_eq!(condition.last_pass, Some(0));
    assert_eq!(
        condition.kill_admitting_pass,
        Some(0),
        "marker tick keeps the admitting pass"
    );
}

#[test]
fn churn_pump_trips_rotation_tripwire_on_shrink() {
    // Twin: the live run disables rotation, so a file that shrinks below
    // the consumed offset (rename replaced it with a shorter one) must
    // latch `rotated` instead of silently evaluating a partial stream.
    // Truncation stands in for the rename: the tripwire keys on the
    // shrink, not the mechanism.
    let dir = tmp("inventory-churn-guard-rotation");
    let mut condition = scripted_churn_condition(&dir);
    std::fs::write(
        &condition.events,
        format!(
            "{}{}",
            guard_admitted_line(GUARD_CHURN_A),
            guard_pass_marker_line(0)
        ),
    )
    .unwrap();
    condition.pump();
    assert!(condition.killed, "kill latch fires on churn-A admission");
    assert!(!condition.rotated, "a growing stream trips nothing");
    std::fs::write(&condition.events, guard_pass_marker_line(1)).unwrap();
    condition.pump();
    assert!(
        condition.rotated,
        "a shrink below the consumed offset latches rotated"
    );
    assert_eq!(
        condition.last_pass,
        Some(0),
        "the post-shrink tick consumes nothing further"
    );
}

#[test]
fn churn_settled_for_stop_needs_kill_and_later_pass_and_birth() {
    // Twin: the progress stop fires only when the kill was attempted and
    // successfully requested for both fixtures, a later pass carrying
    // both post-request exit observations published past the admitting
    // pass, and churn-C's birth is visible. Each missing leg vetoes the
    // stop on its own. A later pass without the exits never stops, even
    // with the kill and the birth.
    let dir = tmp("inventory-churn-guard-stop");
    let mut condition = scripted_churn_condition(&dir);
    condition.anchor = Some(GUARD_ANCHOR);
    condition.churn_a = Some(GUARD_CHURN_A);
    condition.exited.insert(GUARD_ANCHOR);
    condition.exited.insert(GUARD_CHURN_A);
    condition.kill_admitting_pass = Some(0);
    condition.last_pass = Some(1);
    condition.exit_observing_pass = Some(1);
    condition.churn_c = Some(GUARD_CHURN_C);
    assert!(
        !condition.settled_for_stop(),
        "exit pass plus birth without the kill never stop"
    );
    condition.killed = true;
    assert!(
        !condition.settled_for_stop(),
        "a kill attempt without successful requests for both fixtures never stops"
    );
    condition.kill_signalled = true;
    condition.exit_observing_pass = None;
    assert!(
        !condition.settled_for_stop(),
        "the kill without an exit-observing pass never stops"
    );
    condition.exit_observing_pass = Some(0);
    assert!(
        !condition.settled_for_stop(),
        "an exit-observing pass that is not past the admitting pass never stops"
    );
    condition.exit_observing_pass = Some(1);
    condition.churn_c = None;
    assert!(
        !condition.settled_for_stop(),
        "the kill plus an exit-observing pass without churn-C's birth never stops"
    );
    condition.churn_c = Some(GUARD_CHURN_C);
    assert!(
        condition.settled_for_stop(),
        "kill plus exit-observing pass plus birth stop the run"
    );
    condition.kill_admitting_pass = None;
    assert!(
        !condition.settled_for_stop(),
        "a kill without its admitting pass never stops"
    );
}
