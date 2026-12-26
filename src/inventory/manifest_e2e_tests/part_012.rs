/// A cgroup with these programs in it; removed when they have ended.
struct ProgramsCgroup(PathBuf);

impl ProgramsCgroup {
    fn holding(programs: &[E2eProcess]) -> Result<Self> {
        let name = format!("p11scope-two-views-{}", std::process::id());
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

/// Two containers of one image are in one cgroup, each with its own device
/// number for the library: the report has one line for it, with both programs.
#[test]
#[ignore = "privileged: overlay mounts and a cgroup, inventory --cgroup over two views of one library"]
fn privileged_inventory_cgroup_shows_a_shared_library_once() -> Result<()> {
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let workload = E2eWorkload::build_with(&module, &mt_sign_source(), "mt_sign", "twoviews")?;
    let outcome = cgroup_of_two_views(&workload, &module, &observer);
    keep_workload_on_failure(workload, outcome, "TWO_VIEWS")
}

fn cgroup_of_two_views(workload: &E2eWorkload, module: &str, observer: &Path) -> Result<()> {
    let views = crate::fixture_guard::TwoViews::of(Path::new(module), "lib.so");
    // Dropped after the programs, as only an empty cgroup can be removed.
    let cgroup;
    let mut programs = Vec::new();
    for view in ["one.so", "two.so"] {
        let library = views.at(view, "lib.so");
        let library = library.to_str().context("library path")?;
        let gate = workload.path(&format!("{view}.gate"));
        let transcript = workload.path(&format!("{view}.out"));
        let mut program = workload.spawn_paced_signer(&transcript, library, &gate)?;
        program.wait_for("READY ", Duration::from_secs(30))?;
        std::fs::write(&gate, b"open\n")?;
        programs.push(program);
    }
    cgroup = ProgramsCgroup::holding(&programs)?;
    let (out, log) = (workload.path("inv.json"), workload.path("observer.out"));
    let log_file = std::fs::File::create(&log)?;
    let status = Command::new(observer)
        .args(["inventory", "--duration", "15", "--json", "--cgroup"])
        .arg(&cgroup.0)
        .arg("-o")
        .arg(&out)
        .stdin(Stdio::null())
        .stdout(log_file.try_clone()?)
        .stderr(log_file)
        .die_with_parent()
        .status()?;
    let evidence = observer_evidence(&log, &out, &format!("exited {status}"));
    ensure!(status.success(), "{evidence}");
    let report: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&out)?)?;
    let lines: Vec<_> = report["modules"]
        .as_array()
        .context("modules")?
        .iter()
        .filter(|line| line["paths"].to_string().contains("/lib.so"))
        .collect();
    ensure!(lines.len() == 1, "one line for one file: {lines:?}");
    let paths = lines[0]["paths"].as_array().context("paths")?.len();
    ensure!(paths == 2, "both paths of the file: {}", lines[0]);
    let counts: Vec<_> = report["edges"]
        .as_array()
        .context("edges")?
        .iter()
        .filter(|edge| edge["module"] == lines[0]["id"])
        .map(|edge| edge["entries"]["count"].as_u64().unwrap_or(0))
        .collect();
    ensure!(
        counts.len() == 2 && counts.iter().all(|count| *count > 0),
        "both programs are counted: {counts:?}; {evidence}"
    );
    println!("TWO_VIEWS counts={counts:?}");
    drop(programs);
    Ok(())
}
