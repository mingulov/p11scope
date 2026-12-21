impl OwnedCaller {
    fn spawn(path: &Path) -> Result<Self> {
        Self::spawn_inner(path, false)
    }

    fn spawn_inner(path: &Path, gated: bool) -> Result<Self> {
        let mut command = Command::new(path);
        if gated {
            command.arg("GO_REQUIRED");
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .die_with_parent()
            .spawn()?;
        let input = child.stdin.take().context("owned input")?;
        let output = child.stdout.take().context("owned output")?;
        let mut caller = Self {
            child,
            pin: None,
            input,
            output,
            observed: Vec::new(),
        };
        let pin = PidPin::open(caller.child.id()).map_err(anyhow::Error::msg)?;
        pin.pidfd()
            .context("owned fixture requires exact child pidfd custody")?;
        caller.pin = Some(pin);
        let expected = format!("READY {}", caller.child.id());
        ensure!(
            caller.line()? == expected,
            "owned caller did not reach readiness"
        );
        Ok(caller)
    }

    fn line(&mut self) -> Result<String> {
        self.line_within(Duration::from_secs(5))
    }

    /// A hammer's ledger arrives only after every call: a CPU-pinned lane
    /// under singles uprobes runs far past the 5 s reply bound.
    fn ledger_line(&mut self) -> Result<String> {
        self.line_within(Duration::from_secs(180))
    }

    fn line_within(&mut self, bound: Duration) -> Result<String> {
        let deadline = Instant::now() + bound;
        let mut line = vec![];
        while line.len() < 256 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            ensure!(!remaining.is_zero(), "owned caller deadline");
            let mut poll = libc::pollfd {
                fd: self.output.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll borrows one valid owned stdout descriptor.
            let ready = unsafe { libc::poll(&mut poll, 1, remaining.as_millis().min(1000) as i32) };
            if ready == 0 {
                continue;
            }
            if ready < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error.into());
            }
            let mut byte = [0];
            ensure!(
                self.output.read(&mut byte)? == 1,
                "owned caller closed stdout early"
            );
            if byte[0] == b'\n' {
                let reply = String::from_utf8(line)?;
                self.observed.push(reply.clone());
                return Ok(reply);
            }
            line.push(byte[0]);
        }
        bail!("owned caller line exceeded bound")
    }

    fn go(&mut self) -> Result<()> {
        writeln!(self.input, "GO")?;
        self.input.flush()?;
        ensure!(self.line()? == format!("GO {}", self.child.id()));
        Ok(())
    }

    fn call_exact(&mut self, id: u32, rv: u64) -> Result<()> {
        let input = rv.wrapping_sub(u64::from(id));
        writeln!(self.input, "RETURN {id} {input}")?;
        self.input.flush()?;
        ensure!(self.line()? == format!("RETURNED {id} {input} {rv}"));
        Ok(())
    }

    fn call_alias_exact(&mut self, rv: u64) -> Result<()> {
        writeln!(self.input, "RETURN_ALIAS 0 {rv}")?;
        self.input.flush()?;
        ensure!(self.line()? == format!("RETURNED_ALIAS 0 {rv} {rv}"));
        Ok(())
    }

    fn hold_exact_return_in_body(&mut self, id: u32, rv: u64) -> Result<()> {
        let input = rv.wrapping_sub(u64::from(id));
        writeln!(self.input, "ARM {id}")?;
        self.input.flush()?;
        ensure!(self.line()? == format!("ARMED {id}"));
        writeln!(self.input, "RETURN {id} {input}")?;
        self.input.flush()?;
        ensure!(self.line()? == format!("BODY {id}"));
        self.assert_body_held()
    }

    fn resume_exact_return(&mut self, id: u32, rv: u64) -> Result<()> {
        self.resume_body(id)?;
        let input = rv.wrapping_sub(u64::from(id));
        ensure!(self.line()? == format!("RETURNED {id} {input} {rv}"));
        Ok(())
    }

    pub(in crate::attach::inventory) fn start_held_worker(
        &mut self,
        command: &str,
        id: u32,
    ) -> Result<u32> {
        ensure!(["ABANDON", "NONLEADER_EXEC"].contains(&command));
        writeln!(self.input, "{command} {id}")?;
        self.input.flush()?;
        ensure!(self.line()? == format!("THREAD_START {id} 1"));
        let worker = self.line()?;
        let tid: u32 = worker
            .strip_prefix(&format!("WORKER {id} "))
            .context("held worker TID receipt")?
            .parse()?;
        ensure!(
            tid != 0 && tid != self.child.id(),
            "held worker is not a nonleader"
        );
        ensure!(self.line()? == format!("BODY {id}"));
        self.assert_body_held()?;
        Ok(tid)
    }

    fn release_held_worker_exit(&mut self, id: u32, tid: u32) -> Result<()> {
        writeln!(self.input, "THREAD_EXIT")?;
        self.input.flush()?;
        ensure!(self.line()? == format!("ABANDONED {id} {tid}"));
        await_task_released(self.child.id(), tid, Duration::from_secs(5))
    }

    pub(in crate::attach::inventory) fn release_held_worker_exec(&mut self) -> Result<()> {
        writeln!(self.input, "EXEC_THREAD")?;
        self.input.flush()?;
        ensure!(
            self.line()? == format!("READY {}", self.child.id()),
            "nonleader exec did not produce successor readiness"
        );
        Ok(())
    }

    pub(in crate::attach::inventory) fn calls(&mut self, id: u32, calls: u32) -> Result<()> {
        self.start_calls(id, calls)?;
        self.finish_calls(id, calls)
    }

    fn thread_calls(&mut self, id: u32, calls: u32) -> Result<u32> {
        writeln!(self.input, "THREAD {id} {calls}")?;
        self.input.flush()?;
        ensure!(self.line()? == format!("THREAD_START {id} {calls}"));
        let sum = u64::from(calls) * u64::from(id)
            + u64::from(calls) * u64::from(calls.saturating_sub(1)) / 2;
        let receipt = self.line()?;
        let prefix = format!("THREAD_DONE {id} {calls} {sum} ");
        let tid: u32 = receipt
            .strip_prefix(&prefix)
            .context("owned thread receipt mismatch")?
            .parse()?;
        ensure!(
            tid != 0 && tid != self.child.id(),
            "owned worker was not a physical nonleader thread"
        );
        eprintln!("OWNED_THREAD pid={} tid={tid} {receipt}", self.child.id());
        Ok(tid)
    }

    /// Every thread hammers its own endpoint with a constant input: the
    /// independent ledger is sum(t * percalls).
    fn hammer_calls(&mut self, threads: u32, percalls: u32) -> Result<()> {
        writeln!(self.input, "HAMMER {threads} {percalls}")?;
        self.input.flush()?;
        ensure!(
            self.line()? == format!("HAMMER_START {threads} {percalls}"),
            "hammer start receipt differs"
        );
        let total: u64 = (0..u64::from(threads)).sum::<u64>() * u64::from(percalls);
        let ledger = self.ledger_line()?;
        ensure!(
            ledger == format!("HAMMER_DONE {threads} {percalls} {total}"),
            "independent hammer ledger differs: {ledger}"
        );
        eprintln!("OWNED_HAMMER pid={} {ledger}", self.child.id());
        Ok(())
    }

    /// Every thread calls endpoint 0 (one slot, CK_RV 0) through the contended
    /// body, optionally pinned to CPU 0; the independent ledger counts calls.
    fn hammer_shared_calls(
        &mut self,
        threads: u32,
        percalls: u32,
        spin: u32,
        pin: bool,
    ) -> Result<()> {
        let pin = u32::from(pin);
        writeln!(
            self.input,
            "HAMMER_SHARED {threads} {percalls} {spin} {pin}"
        )?;
        self.input.flush()?;
        ensure!(
            self.line()? == format!("HAMMER_SHARED_START {threads} {percalls} {spin} {pin}"),
            "shared hammer start receipt differs"
        );
        let total = u64::from(percalls) * u64::from(threads);
        let ledger = self.ledger_line()?;
        ensure!(
            ledger == format!("HAMMER_SHARED_DONE {threads} {percalls} {total}"),
            "independent shared hammer ledger differs: {ledger}"
        );
        eprintln!("OWNED_HAMMER_SHARED pid={} {ledger}", self.child.id());
        Ok(())
    }

    fn fanout_calls(&mut self, threads: u32, percalls: u32) -> Result<()> {
        self.start_fanout(threads, percalls)?;
        self.finish_fanout(threads, percalls)
    }

    fn start_fanout(&mut self, threads: u32, percalls: u32) -> Result<()> {
        writeln!(self.input, "FANOUT {threads} {percalls}")?;
        self.input.flush()?;
        ensure!(
            self.line()? == format!("FANOUT_START {threads} {percalls}"),
            "fanout start receipt differs"
        );
        Ok(())
    }

    fn finish_fanout(&mut self, threads: u32, percalls: u32) -> Result<()> {
        let mut total = 0u64;
        for t in 0..threads {
            total += u64::from(percalls) * u64::from(t)
                + u64::from(percalls) * u64::from(percalls.saturating_sub(1)) / 2;
        }
        let ledger = self.line()?;
        ensure!(
            ledger == format!("FANOUT_DONE {threads} {percalls} {total}"),
            "independent fanout ledger differs: {ledger}"
        );
        eprintln!("OWNED_FANOUT pid={} {ledger}", self.child.id());
        Ok(())
    }

    pub(in crate::attach::inventory) fn exec_self(&mut self) -> Result<()> {
        writeln!(self.input, "EXEC")?;
        self.input.flush()?;
        ensure!(self.line()? == format!("READY {}", self.child.id()));
        eprintln!("OWNED_EXEC pid={}", self.child.id());
        Ok(())
    }

    fn start_calls(&mut self, id: u32, calls: u32) -> Result<()> {
        writeln!(self.input, "CALL {id} {calls}")?;
        self.input.flush()?;
        ensure!(self.line()? == format!("START {id} {calls}"));
        Ok(())
    }

    pub(in crate::attach::inventory) fn hold_call_in_body(
        &mut self,
        id: u32,
        calls: u32,
    ) -> Result<()> {
        ensure!(calls != 0);
        writeln!(self.input, "ARM {id}")?;
        self.input.flush()?;
        ensure!(self.line()? == format!("ARMED {id}"));
        self.start_calls(id, calls)?;
        let receipt = self.line()?;
        ensure!(receipt == format!("BODY {id}"));
        eprintln!("OWNED_BODY pid={} {receipt}", self.child.id());
        self.assert_body_held()
    }

    fn assert_body_held(&mut self) -> Result<()> {
        let mut poll = libc::pollfd {
            fd: self.output.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll borrows one valid owned stdout descriptor.
        ensure!(
            unsafe { libc::poll(&mut poll, 1, 50) } == 0,
            "owned body advanced before explicit resume"
        );
        ensure!(self.child.try_wait()?.is_none(), "held child exited");
        Ok(())
    }

    pub(in crate::attach::inventory) fn resume_body(&mut self, id: u32) -> Result<()> {
        writeln!(self.input, "RESUME")?;
        self.input.flush()?;
        ensure!(self.line()? == format!("RESUMED {id}"));
        Ok(())
    }

    pub(in crate::attach::inventory) fn finish_calls(&mut self, id: u32, calls: u32) -> Result<()> {
        let sum = u64::from(calls) * u64::from(id)
            + u64::from(calls) * u64::from(calls.saturating_sub(1)) / 2;
        let ledger = self.line()?;
        ensure!(
            ledger == format!("DONE {id} {calls} {sum}"),
            "independent owned ledger differs: {ledger}"
        );
        eprintln!("OWNED_LEDGER pid={} {ledger}", self.child.id());
        Ok(())
    }

    pub(in crate::attach::inventory) fn finish(&mut self) -> Result<()> {
        writeln!(self.input, "EXIT")?;
        self.input.flush()?;
        ensure!(
            self.pin
                .as_ref()
                .context("owned pidfd")?
                .wait_ready(Some(Duration::from_secs(3)))?,
            "owned fixture pidfd exit deadline"
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = self.child.try_wait()? {
                ensure!(status.success());
                ensure!(
                    self.pin
                        .as_ref()
                        .context("owned pidfd")?
                        .original_exited()
                        .map_err(anyhow::Error::msg)?,
                    "owned fixture original generation did not exit"
                );
                return Ok(());
            }
            ensure!(Instant::now() < deadline, "owned exit deadline");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
impl Drop for OwnedCaller {
    fn drop(&mut self) {
        let signalled = self
            .pin
            .as_ref()
            .is_some_and(|pin| pin.send_signal(libc::SIGKILL).is_ok());
        if !signalled {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

pub(super) fn task4_emit_link_capability(expected_entries: usize, capability: &str) -> Result<()> {
    ensure!(
        expected_entries > 0
            && matches!(
                capability,
                "base_only_5_15" | "partial_type_offset" | "full_type_offset_cookie"
            )
    );
    eprintln!("TASK4_LINK_CAPABILITY entries={expected_entries} capability={capability}");
    Ok(())
}

pub(super) fn detailed_map_data(map: &Map) -> Result<&MapData> {
    match map {
        Map::Array(data)
        | Map::CgroupArray(data)
        | Map::HashMap(data)
        | Map::LruHashMap(data)
        | Map::PerCpuArray(data)
        | Map::PerCpuHashMap(data)
        | Map::ProgramArray(data)
        | Map::RingBuf(data)
        | Map::Unsupported(data) => Ok(data),
        _ => bail!("unexpected Detailed map variant in Task 4 gate"),
    }
}

fn task4_hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn task4_digest_hex(digest: impl AsRef<[u8]>) -> String {
    digest
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

const TASK4_FILE_LIMIT: usize = 16 * 1024 * 1024;
const TASK4_LEGACY_ROW_LIMIT: usize = 20_000;

fn task4_row_limit(case: &str, name: &str, endpoints: usize) -> Result<usize> {
    if case != "inventory" {
        return Ok(TASK4_LEGACY_ROW_LIMIT);
    }
    // A sweep emits four N-cell USAGE dumps, N per-call transitions and
    // five phase/terminal rows: 5N + 5 raw rows. Keep bounded headroom for
    // diagnostics without letting a loop produce ten times the owned work.
    // Ledger: N calls plus repeats/barriers. Links: N entries + two owners.
    // Rendered output is currently empty; allow one line per endpoint.
    let (per_endpoint, fixed) = match name {
        "raw" => (8usize, 64),
        "ledger" => (2, 64),
        "links" => (2, 8),
        "rendered" => (1, 64),
        _ => bail!("unrecognized Inventory evidence file: {name}"),
    };
    endpoints
        .checked_mul(per_endpoint)
        .and_then(|rows| rows.checked_add(fixed))
        .context("Task 4 evidence row budget overflow")
}

struct Task4Rows {
    path: PathBuf,
    file: std::fs::File,
    rows: usize,
    bytes: usize,
    row_limit: usize,
}

impl Task4Rows {
    fn create(
        directory: &Path,
        index: usize,
        name: &str,
        suffix: &str,
        case: &str,
        endpoints: usize,
    ) -> Result<Self> {
        let row_limit = task4_row_limit(case, name, endpoints)?;
        let path = directory.join(format!("case-{index:02}-{name}.{suffix}"));
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        Ok(Self {
            path,
            file,
            rows: 0,
            bytes: 0,
            row_limit,
        })
    }

    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!(
            self.bytes
                .checked_add(bytes.len())
                .is_some_and(|n| n <= TASK4_FILE_LIMIT),
            "Task 4 evidence file exceeded 16 MiB: {}",
            self.path.display()
        );
        ensure!(
            self.rows < self.row_limit,
            "Task 4 evidence row limit exceeded ({}): {}",
            self.row_limit,
            self.path.display()
        );
        self.file.write_all(bytes)?;
        self.bytes += bytes.len();
        self.rows += 1;
        Ok(())
    }

    fn json(&mut self, row: serde_json::Value) -> Result<()> {
        let mut bytes = serde_json::to_vec(&row)?;
        bytes.push(b'\n');
        self.write(&bytes)
    }

    fn contents(&mut self) -> Result<Vec<u8>> {
        self.file.flush()?;
        let bytes = std::fs::read(&self.path)?;
        ensure!(bytes.len() == self.bytes && bytes.len() <= TASK4_FILE_LIMIT);
        Ok(bytes)
    }
}

struct Task4Evidence {
    directory: PathBuf,
    index: usize,
    case: &'static str,
    control: Option<(&'static str, &'static str, &'static str, &'static str)>,
    profile: &'static str,
    fixture_sha256: String,
    offsets_sha256: String,
    object_sha256: String,
    ledger: Task4Rows,
    raw: Task4Rows,
    links: Option<Task4Rows>,
    registration: Option<Task4Rows>,
    rendered: Task4Rows,
    resources: Vec<serde_json::Value>,
    ledger_calls: usize,
    raw_calls: usize,
}
