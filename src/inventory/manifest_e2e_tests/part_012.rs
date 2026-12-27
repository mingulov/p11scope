/// A cgroup with these programs in it; removed when they have ended.
struct ProgramsCgroup(PathBuf);

impl ProgramsCgroup {
    fn holding(programs: &[E2eProcess]) -> Result<Self> {
        let name = format!("p11scope-programs-{}", std::process::id());
        let path = Path::new("/sys/fs/cgroup").join(name);
        std::fs::create_dir(&path)?;
        let cgroup = Self(path);
        for program in programs {
            let pid = program.child.id().to_string();
            std::fs::write(cgroup.0.join("cgroup.procs"), pid)?;
        }
        Ok(cgroup)
    }
}

impl Drop for ProgramsCgroup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.0);
    }
}

/// Which of the two programs call the library while the observer runs.
#[derive(Clone, Copy, PartialEq)]
enum Calls {
    Both,
    /// The first has it loaded and waits.
    SecondOnly,
    /// The first ends before the second calls.
    SecondAfterFirst,
}

/// Two containers of one image are in one cgroup, each with its own device
/// number for the library: the report has one line for it, with both programs.
#[test]
#[ignore = "privileged: overlay mounts and a cgroup, inventory --cgroup over two views of one library"]
fn privileged_inventory_cgroup_shows_a_shared_library_once() -> Result<()> {
    two_views_in_a_cgroup(Calls::Both)
}

/// Also when the only program that calls is in the second container.
#[test]
#[ignore = "privileged: overlay mounts and a cgroup, inventory --cgroup where only the second program calls"]
fn privileged_inventory_cgroup_judges_a_library_only_the_second_container_calls() -> Result<()> {
    two_views_in_a_cgroup(Calls::SecondOnly)
}

/// Also when the program of the first container has ended by then.
#[test]
#[ignore = "privileged: overlay mounts and a cgroup, inventory --cgroup where the first program ends first"]
fn privileged_inventory_cgroup_judges_a_library_after_the_first_container_ended() -> Result<()> {
    two_views_in_a_cgroup(Calls::SecondAfterFirst)
}

fn two_views_in_a_cgroup(calls: Calls) -> Result<()> {
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let workload = E2eWorkload::build_with(&module, &mt_sign_source(), "mt_sign", "twoviews")?;
    let outcome = cgroup_of_two_views(&workload, &module, &observer, calls);
    keep_workload_on_failure(workload, outcome, "TWO_VIEWS")
}

fn cgroup_of_two_views(
    workload: &E2eWorkload,
    module: &str,
    observer: &Path,
    calls: Calls,
) -> Result<()> {
    let views = crate::fixture_guard::TwoViews::of(Path::new(module), "lib.so");
    // Dropped after the programs, as only an empty cgroup can be removed.
    let cgroup;
    let mut programs = Vec::new();
    let mut gates = Vec::new();
    for view in ["one.so", "two.so"] {
        let library = views.at(view, "lib.so");
        let library = library.to_str().context("library path")?;
        let gate = workload.path(&format!("{view}.gate"));
        let transcript = workload.path(&format!("{view}.out"));
        let mut program = workload.spawn_paced_signer(&transcript, library, &gate)?;
        program.wait_for("READY ", Duration::from_secs(30))?;
        programs.push(program);
        gates.push(gate);
    }
    cgroup = ProgramsCgroup::holding(&programs)?;
    if calls != Calls::SecondOnly {
        std::fs::write(&gates[0], b"open\n")?;
    }
    if calls == Calls::Both {
        std::fs::write(&gates[1], b"open\n")?;
    }
    let (out, log) = (workload.path("inv.json"), workload.path("observer.out"));
    let log_file = std::fs::File::create(&log)?;
    let mut observing = Command::new(observer)
        .args(["inventory", "--duration", "15", "--json", "--cgroup"])
        .arg(&cgroup.0)
        .arg("-o")
        .arg(&out)
        .stdin(Stdio::null())
        .stdout(log_file.try_clone()?)
        .stderr(log_file)
        .die_with_parent()
        .spawn()?;
    if calls != Calls::Both {
        // The first scan has seen both programs.
        while max_applied_pass(&log).is_none() {
            if let Some(status) = observing.try_wait()? {
                let how = format!("exited {status}");
                anyhow::bail!("no scan: {}", observer_evidence(&log, &out, &how));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if calls == Calls::SecondAfterFirst {
            drop(programs.remove(0));
        }
        std::fs::write(&gates[1], b"open\n")?;
    }
    let status = observing.wait()?;
    let evidence = observer_evidence(&log, &out, &format!("exited {status}"));
    ensure!(status.success(), "{evidence}");
    let text = std::fs::read_to_string(&out)?;
    let report: serde_json::Value = serde_json::from_str(&text)?;
    let lines: Vec<_> = report["modules"]
        .as_array()
        .context("modules")?
        .iter()
        .filter(|line| line["paths"].to_string().contains("/lib.so"))
        .collect();
    ensure!(lines.len() == 1, "one line for one file: {lines:?}");
    let paths = lines[0]["paths"].as_array().context("paths")?.len();
    ensure!(paths == 2, "both paths of the file: {}", lines[0]);
    // The library is hooked, so nothing says that it was not looked at.
    ensure!(!text.contains("did not judge"), "{}", lines[0]);
    let counts: Vec<_> = report["edges"]
        .as_array()
        .context("edges")?
        .iter()
        .filter(|edge| edge["module"] == lines[0]["id"])
        .map(|edge| edge["entries"]["count"].as_u64().unwrap_or(0))
        .collect();
    let called = counts.iter().filter(|count| **count > 0).count();
    // A program that has ended is no longer among them.
    let expected = match calls {
        Calls::Both => (2, 2),
        Calls::SecondOnly => (2, 1),
        Calls::SecondAfterFirst => (1, 1),
    };
    ensure!(
        (counts.len(), called) == expected,
        "the programs that call are counted: {counts:?}; {evidence}"
    );
    println!("TWO_VIEWS counts={counts:?}");
    drop(programs);
    Ok(())
}

const CGROUP_SIGNS: u64 = 200;

/// More programs with one library than one pass scans, two of them signing: the
/// report has the keys of these two only, each in one row of one key session.
/// A third signer outside of the cgroup is not in it.
#[test]
#[ignore = "privileged: a cgroup of 42 programs with one library, --key-operations rows of its two signers"]
fn privileged_inventory_cgroup_key_operations_of_two_signers_among_42_programs() -> Result<()> {
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let workload = E2eWorkload::build_with(&module, &mt_sign_source(), "mt_sign", "cgroupkeys")?;
    let outcome = two_signers_in_a_cgroup(&workload, &module, &observer, 42);
    keep_workload_on_failure(workload, outcome, "CGROUP_KEYS")
}

fn two_signers_in_a_cgroup(
    workload: &E2eWorkload,
    module: &str,
    observer: &Path,
    members: usize,
) -> Result<()> {
    let (gate, never) = (workload.path("gate"), workload.path("never"));
    let cgroup;
    let mut programs = Vec::new();
    // The first two sign, and so does the last, which stays outside.
    for index in 0..=members {
        let signs = index < 2 || index == members;
        let out = workload.path(&format!("program-{index}.out"));
        let work = (1, u32::try_from(CGROUP_SIGNS)?);
        let gate = if signs { &gate } else { &never };
        programs.push(workload.spawn_mt_sign_paused(&out, module, gate, work, 50)?);
    }
    for program in &mut programs {
        program.wait_for("READY ", Duration::from_secs(60))?;
    }
    cgroup = ProgramsCgroup::holding(&programs[..members])?;
    let (out, log) = (workload.path("inv.json"), workload.path("observer.out"));
    let log_file = std::fs::File::create(&log)?;
    let mut observing = Command::new(observer)
        .args(["inventory", "--key-operations", "--duration", "55", "--json"])
        .arg("--cgroup")
        .arg(&cgroup.0)
        .arg("-o")
        .arg(&out)
        .stdin(Stdio::null())
        .stdout(log_file.try_clone()?)
        .stderr(log_file)
        .die_with_parent()
        .spawn()?;
    while !std::fs::read_to_string(&log)?.contains("(key operations: recorded)") {
        if let Some(status) = observing.try_wait()? {
            let how = format!("exited {status} before key tracking");
            anyhow::bail!("{}", observer_evidence(&log, &out, &how));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    std::fs::write(&gate, b"open\n")?;
    for signer in [0, 1, members] {
        programs[signer].wait_for("LEDGER ", Duration::from_secs(60))?;
    }
    ensure!(
        observing.try_wait()?.is_none(),
        "the observer ended before the signers were done"
    );
    let status = observing.wait()?;
    let evidence = observer_evidence(&log, &out, &format!("exited {status}"));
    ensure!(status.success(), "{evidence}");
    let report: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&out)?)?;
    let pids: BTreeMap<_, _> = (report["callers"].as_array().context("callers")?.iter())
        .filter_map(|caller| Some((caller["id"].as_str()?, caller["pid"].as_u64()?)))
        .collect();
    let outsider = u64::from(programs[members].child.id());
    ensure!(!pids.values().any(|pid| *pid == outsider), "{evidence}");
    let sessions: BTreeMap<_, _> = (report["instances"].as_array().context("instances")?.iter())
        .filter_map(|session| Some((session["id"].as_str()?, *pids.get(session["caller"].as_str()?)?)))
        .collect();
    let observations = &report["object_observations"];
    let mut rows: Vec<_> = (observations["key_operations"].as_array().context("key rows")?)
        .iter()
        .map(|row| {
            let pid = row["instance"].as_str().and_then(|id| sessions.get(id));
            (pid.copied(), row["category"].as_str(), row["completed"].as_u64())
        })
        .filter(|(_, category, _)| *category == Some("sign"))
        .collect();
    rows.sort_unstable();
    let mut signers = [0, 1].map(|index| u64::from(programs[index].child.id()));
    signers.sort_unstable();
    println!("CGROUP_KEYS members={members} sessions={} rows={rows:?}", sessions.len());
    let expected = signers.map(|pid| (Some(pid), Some("sign"), Some(CGROUP_SIGNS)));
    ensure!(
        rows == expected,
        "one key row for each signer {signers:?}: {rows:?}; {}; {evidence}",
        observations["gaps"]
    );
    for pid in signers {
        let known = sessions.values().filter(|of| **of == pid).count();
        ensure!(known == 1, "one key session for pid {pid}: {known}; {evidence}");
    }
    drop(programs);
    Ok(())
}
