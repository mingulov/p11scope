
impl BankProofDriver {
    /// Single-load cell: one object owns both banks' maps; slot A is
    /// installed and current, slot B is empty. No birth attach (ambient
    /// births must not spend tickets in deterministic cells). The
    /// driver serves `backend` only; attaching the other backend
    /// refuses, so no map instance ever sees two attach types.
    pub fn setup(pin_tag: &str, backend: Backend) -> anyhow::Result<Self> {
        let dir = cell_dir(pin_tag)?;
        let fixture = compile_fixture(&dir)?;
        let bytes = proof_object_bytes()?;
        let bpf = aya::EbpfLoader::new()
            .allow_unsupported_maps()
            .load(&bytes)?;
        let mut driver = Self {
            dir,
            fixture,
            loads: HashMap::new(),
            slot_state: [SlotState::Empty, SlotState::Empty],
            slot_load: [None, None],
            slot_inc: [0, 0],
            query_loaded: HashSet::new(),
            bpffs: None,
            bank_seq: 0,
            multi_links: Vec::new(),
            backend,
        };
        driver.loads.insert("shared".to_string(), BankLoad { bpf });
        driver.publish_shared()?;
        // Slot A: publish its control, load its programs, install it.
        {
            let shared = driver.loads.get_mut("shared").expect("shared load");
            shared.array_set("COOKIE_CTL", 0, fresh_control())?;
            shared.array_set("COOKIE_CTL_B", 0, fresh_control())?;
        }
        driver.load_bank_progs("shared", 0)?;
        driver.install_slot(0, "shared")?;
        driver.slot_state = [SlotState::Current, SlotState::Empty];
        driver.slot_load = [Some("shared".to_string()), None];
        driver.slot_inc = [1, 0];
        {
            let shared = driver.loads.get_mut("shared").expect("shared load");
            shared.array_set("BANK_SELECT", 0, select_value(0, 1, [1, 0]))?;
        }
        Ok(driver)
    }

    /// Multi-load cell: a dispatcher load owns the shared maps through a
    /// private bpffs; bank slot A gets its own load reusing those pins.
    /// Used by the second-rollover and late-incarnation cells. Serves
    /// `backend` only, like [`Self::setup`].
    pub fn setup_shared(pin_tag: &str, backend: Backend) -> anyhow::Result<Self> {
        let dir = cell_dir(pin_tag)?;
        let fixture = compile_fixture(&dir)?;
        let bpffs = BpffsGuard::armed(mount_bpffs(&dir)?);
        let bytes = proof_object_bytes()?;
        let mut loader = aya::EbpfLoader::new();
        loader.allow_unsupported_maps();
        for name in SHARED_PIN_MAPS {
            loader.map_pin_path(name, bpffs.point().join(name));
        }
        let bpf = loader.load(&bytes)?;
        let mut driver = Self {
            dir,
            fixture,
            loads: HashMap::new(),
            slot_state: [SlotState::Empty, SlotState::Empty],
            slot_load: [None, None],
            slot_inc: [0, 0],
            query_loaded: HashSet::new(),
            bpffs: Some(bpffs),
            bank_seq: 0,
            multi_links: Vec::new(),
            backend,
        };
        driver.loads.insert("shared".to_string(), BankLoad { bpf });
        driver.publish_shared()?;
        let key = driver.prepare_bank_load(0)?;
        driver.load_bank_progs(&key, 0)?;
        driver.install_slot(0, &key)?;
        driver.slot_state = [SlotState::Current, SlotState::Empty];
        driver.slot_load[0] = Some(key);
        driver.slot_inc = [1, 0];
        {
            let shared = driver.loads.get_mut("shared").expect("shared load");
            shared.array_set("BANK_SELECT", 0, select_value(0, 1, [1, 0]))?;
        }
        Ok(driver)
    }

    fn publish_shared(&mut self) -> anyhow::Result<()> {
        let shared = self.loads.get_mut("shared").expect("shared load");
        shared.array_set("BANK_GATE", 0, [0u8; 8])?;
        shared.array_set("BANK_GATE", 1, [0u8; 8])?;
        for slot in 0..3u32 {
            shared.array_set("IMAGE_BANK_ACCOUNT", slot, [0u8; BANK_ACCOUNT_SIZE])?;
        }
        Ok(())
    }

    /// Load one more bank object reusing the shared pins; returns its key.
    fn prepare_bank_load(&mut self, slot: u32) -> anyhow::Result<String> {
        let bpffs = self
            .bpffs
            .as_ref()
            .expect("multi-load cell")
            .point()
            .to_path_buf();
        let bytes = proof_object_bytes()?;
        let mut loader = aya::EbpfLoader::new();
        loader.allow_unsupported_maps();
        for name in SHARED_PIN_MAPS {
            loader.map_pin_path(name, bpffs.join(name));
        }
        let bpf = loader.load(&bytes)?;
        self.bank_seq += 1;
        let key = format!("bank{slot}-{}", self.bank_seq);
        let mut load = BankLoad { bpf };
        if slot == 0 {
            load.array_set("COOKIE_CTL", 0, fresh_control())?;
        } else {
            load.array_set("COOKIE_CTL_B", 0, fresh_control())?;
        }
        self.loads.insert(key.clone(), load);
        Ok(key)
    }

    fn entry_prog(slot: u32) -> &'static str {
        if slot == 0 {
            "p11_bank_entry_a"
        } else {
            "p11_bank_entry_b"
        }
    }

    fn birth_prog(slot: u32) -> &'static str {
        if slot == 0 {
            "p11_bank_birth_a"
        } else {
            "p11_bank_birth_b"
        }
    }

    /// Load a bank's slot programs (entry + birth) in its own load.
    /// The entry loads exactly once, with this driver's backend
    /// attach type (plain under Singles, multi under Multi); since
    /// CVE-2025-40123 a program array keeps its first program's
    /// expected attach type, loading one entry both ways in one map
    /// instance is refused with EINVAL after verification (the guard
    /// array the entries reference would see two types). Birth is a
    /// BTF tracepoint under both backends.
    fn load_bank_progs(&mut self, key: &str, slot: u32) -> anyhow::Result<()> {
        let load = self.loads.get_mut(key).expect("bank load present");
        let entry: &mut aya::programs::UProbe = load
            .bpf
            .program_mut(Self::entry_prog(slot))
            .ok_or_else(|| anyhow::anyhow!("no such program"))?
            .try_into()?;
        if self.backend == Backend::Multi {
            entry.load_multi()?;
        } else {
            entry.load()?;
        }
        let birth: &mut aya::programs::BtfTracePoint = load
            .bpf
            .program_mut(Self::birth_prog(slot))
            .ok_or_else(|| anyhow::anyhow!("no such program"))?
            .try_into()?;
        let btf = aya::Btf::from_sys_fs()?;
        birth.load("task_newtask", &btf)?;
        Ok(())
    }

    /// The one owner array this driver's backend installs into (each
    /// driver loads its slot roots with one attach type); install_slot
    /// spells the same match inline for its completeness check.
    fn owner_array(&self) -> &'static str {
        match self.backend {
            Backend::Singles => "BANK_PROGS_SINGLES",
            Backend::Multi => "BANK_PROGS_MULTI",
        }
    }

    /// Install a bank's programs into this driver's owner array. Each
    /// entry-owner array holds a tail target carrying its own attach
    /// type: since CVE-2025-40123 a program array records the first
    /// program's expected attach type and refuses callers with a
    /// different one, so the Singles array holds a plain entry and
    /// the Multi array a multi entry (as the product does for its
    /// pair continuation, which likewise carries its caller's type).
    /// Each driver serves one backend, so each slot root is installed
    /// once and the guard array it references keeps one expected
    /// attach type per map instance. This is a pure install: the
    /// entry FD comes from the load above, nothing is detached or
    /// reloaded, and entry programs are never attached (only
    /// dispatcher, return, reference, birth, exec and query programs
    /// attach).
    fn install_slot(&mut self, slot: u32, key: &str) -> anyhow::Result<()> {
        let fd_entry = {
            let load = self.loads.get(key).expect("bank load present");
            load.bpf
                .program(Self::entry_prog(slot))
                .ok_or_else(|| anyhow::anyhow!("no such program"))?
                .fd()?
                .try_clone()?
        };
        {
            let array = match self.backend {
                Backend::Singles => "BANK_PROGS_SINGLES",
                Backend::Multi => "BANK_PROGS_MULTI",
            };
            let shared = self.loads.get_mut("shared").expect("shared load");
            let map = shared.bpf.map_mut(array).expect("proof array present");
            let mut programs = aya::maps::ProgramArray::try_from(map)?;
            programs.set(slot, &fd_entry, 0)?;
        }
        let fd_birth = {
            let load = self.loads.get(key).expect("bank load present");
            load.bpf
                .program(Self::birth_prog(slot))
                .ok_or_else(|| anyhow::anyhow!("no such program"))?
                .fd()?
                .try_clone()?
        };
        let shared = self.loads.get_mut("shared").expect("shared load");
        let map = shared
            .bpf
            .map_mut("BANK_PROGS_BIRTH")
            .expect("proof array present");
        let mut programs = aya::maps::ProgramArray::try_from(map)?;
        programs.set(slot, &fd_birth, 0)?;
        Ok(())
    }

    /// Re-install a slot's programs (restores service after the N11
    /// tail-call-failure injection without touching map contents).
    pub fn reinstall(&mut self, slot: u32) -> anyhow::Result<()> {
        let key = self.bank_load_key(slot).to_string();
        self.install_slot(slot, &key)
    }

    /// Clear one owner array slot (the N11 tail-call-failure injection).
    pub fn clear_array(&mut self, array: &str, slot: u32) -> anyhow::Result<()> {
        let shared = self.loads.get_mut("shared").expect("shared load");
        shared.array_clear(array, slot)
    }

    /// Prepare a bank slot: assign its fixed incarnation, then fresh
    /// programs installed, not yet current. The fixed word is written
    /// while the slot is empty or reclaimed (nothing in flight) and
    /// verified by read-back; the bank entry stamps it from then on.
    /// Refuses unless the slot is empty or reclaimed (N11 third preparation
    /// while the old bank is retained refuses here).
    pub fn prepare(&mut self, slot: u32) -> anyhow::Result<()> {
        let index = slot as usize;
        anyhow::ensure!(
            matches!(
                self.slot_state[index],
                SlotState::Empty | SlotState::Reclaimed
            ),
            "preparing slot {slot} while {:?}: refused",
            self.slot_state[index]
        );
        let incarnation = next_incarnation(&self.slot_inc);
        {
            let shared = self.loads.get_mut("shared").expect("shared load");
            let current: [u8; BANK_SELECT_SIZE] = shared.array("BANK_SELECT", 0)?;
            shared.array_set(
                "BANK_SELECT",
                0,
                set_fixed_word(&current, slot, incarnation),
            )?;
            let back: [u8; BANK_SELECT_SIZE] = shared.array("BANK_SELECT", 0)?;
            let fixed = decode_select(&back).fixed[index];
            anyhow::ensure!(
                fixed == incarnation,
                "slot {slot} fixed incarnation read back as {fixed}"
            );
        }
        self.slot_inc[index] = incarnation;
        if self.bpffs.is_some() {
            let key = self.prepare_bank_load(slot)?;
            self.load_bank_progs(&key, slot)?;
            self.install_slot(slot, &key)?;
            self.slot_load[index] = Some(key);
        } else {
            self.load_bank_progs("shared", slot)?;
            self.install_slot(slot, "shared")?;
            self.slot_load[index] = Some("shared".to_string());
        }
        self.slot_state[index] = SlotState::Prepared;
        Ok(())
    }

    /// Flip `BANK_SELECT` to a prepared bank (Session-owned cut):
    /// publish the slot and the fixed incarnation its prepare
    /// assigned. Refuses an unprepared slot, an incarnation that is
    /// not the prepared one, and any reuse of another slot's
    /// identity; verifies the kernel carries the fixed word before
    /// the flip word moves, and that the flip preserved the fixed
    /// words after.
    pub fn flip(&mut self, bank: u64, incarnation: u64) -> anyhow::Result<()> {
        anyhow::ensure!(bank < 2, "bank slot out of range");
        let index = bank as usize;
        anyhow::ensure!(
            self.slot_state[index] == SlotState::Prepared,
            "flipping to unprepared slot {bank}"
        );
        anyhow::ensure!(
            incarnation == self.slot_inc[index],
            "flip publishes incarnation {incarnation} but slot {bank} prepared fixed {}",
            self.slot_inc[index]
        );
        for (slot, seen) in self.slot_inc.iter().enumerate() {
            if slot != index {
                anyhow::ensure!(
                    incarnation != *seen,
                    "incarnation {incarnation} reuses slot {slot} identity"
                );
            }
        }
        let shared = self.loads.get_mut("shared").expect("shared load");
        let current: [u8; BANK_SELECT_SIZE] = shared.array("BANK_SELECT", 0)?;
        let before = decode_select(&current);
        anyhow::ensure!(
            before.fixed[index] == incarnation,
            "slot {bank} fixed incarnation is {}, not the prepared {incarnation}",
            before.fixed[index]
        );
        shared.array_set(
            "BANK_SELECT",
            0,
            flip_select_word(&current, bank, incarnation),
        )?;
        let back: [u8; BANK_SELECT_SIZE] = shared.array("BANK_SELECT", 0)?;
        let after = decode_select(&back);
        anyhow::ensure!(
            after.bank == bank && after.incarnation == incarnation,
            "flip word read back as ({}, {})",
            after.bank,
            after.incarnation
        );
        anyhow::ensure!(
            after.fixed == before.fixed,
            "flip preserved fixed {:?}, read back {:?}",
            before.fixed,
            after.fixed
        );
        for (slot, state) in self.slot_state.iter_mut().enumerate() {
            if slot == index {
                *state = SlotState::Current;
            } else if *state == SlotState::Current {
                *state = SlotState::Retained;
            }
        }
        Ok(())
    }

    /// Closed-zero for a retained slot: its gate drained (no
    /// selected-but-unadmitted call outstanding), no live calls, no
    /// routes. Every in-flight call holds at least one of the
    /// three. Query links in these cells are run-and-done (never
    /// held), so no query or continuation lease can be outstanding
    /// here.
    pub fn closed_zero(&self, slot: u32) -> anyhow::Result<bool> {
        let account = self.account(slot)?;
        let gate = self.gate(slot)?;
        let rows = self.start_rows_for_slot(slot)?;
        Ok(closed_zero_admission(account.live, rows.len(), gate))
    }

    /// Reclaim a retained slot after closed-zero. Single-load cells clear
    /// the array slots; multi-load cells additionally drop the bank load,
    /// so its map objects are gone (A-prime asserts).
    pub fn reclaim(&mut self, slot: u32) -> anyhow::Result<()> {
        let index = slot as usize;
        anyhow::ensure!(
            self.slot_state[index] == SlotState::Retained,
            "reclaiming slot {slot} while {:?}: refused",
            self.slot_state[index]
        );
        anyhow::ensure!(self.closed_zero(slot)?, "slot {slot} not closed-zero");
        {
            // Clear exactly what install_slot set: the other backend's
            // array never held this slot, so deleting it fails ENOENT.
            let owner = self.owner_array();
            let shared = self.loads.get_mut("shared").expect("shared load");
            for array in [owner, "BANK_PROGS_BIRTH"] {
                shared.array_clear(array, slot)?;
            }
        }
        if self.bpffs.is_some() {
            let key = self.slot_load[index].take().expect("bank load key");
            self.loads.remove(&key);
        }
        self.slot_state[index] = SlotState::Reclaimed;
        Ok(())
    }

    /// Attach one bank slot's entry program directly (no dispatcher)
    /// plus the shared return path. N5 leg (b): the dispatcher-off
    /// baseline with identical per-call work (cookie, ticket, seed,
    /// START row, route, completion). The slot entry loads once per
    /// driver in `load_bank_progs` with this driver's backend type,
    /// so this method attaches the already-loaded program without
    /// reloading (Multi links it through a real multi link like
    /// `attach_entry`; Singles through aya attach). The directly
    /// attached entry still releases a gate ref once per call (the
    /// native enter cores release on every path) without a
    /// dispatcher taking them, so the N5 leg pre-takes its run's
    /// releases up front ([`Self::pre_take_gate`]) and asserts the
    /// gate ends back at 0 like every traced leg.
    pub fn attach_direct_entry(&mut self, backend: Backend, slot: u32) -> anyhow::Result<()> {
        anyhow::ensure!(
            backend == self.backend,
            "attaching {backend:?} direct on a {:?} driver: refused (one backend per driver keeps one attach type per program array)",
            self.backend
        );
        anyhow::ensure!(slot < 2, "direct slot {slot} out of range");
        let fixture = self.fixture.clone();
        let entry = Self::entry_prog(slot);
        if backend == Backend::Multi {
            let offset = fixture_symbol_file_offset(&fixture, TARGET_SYMBOL)?;
            let pid =
                crate::attach::multi_link_pid(aya::programs::uprobe::UProbeScope::AllProcesses);
            let prog_fd = {
                let shared = self.loads.get_mut("shared").expect("shared load");
                let probe: &mut aya::programs::UProbe = shared
                    .bpf
                    .program_mut(entry)
                    .ok_or_else(|| anyhow::anyhow!("no such program"))?
                    .try_into()?;
                // No load here: load_bank_progs already loaded this
                // entry once with the driver's type; reloading would
                // fail AlreadyLoaded.
                probe.fd()?.as_fd().as_raw_fd()
            };
            let link = scopekit_uprobe_multi::attach_group(
                prog_fd,
                pid,
                &fixture,
                &[offset],
                &[COOKIE_MULTI],
                false,
            )
            .map_err(|error| anyhow::anyhow!("multi link direct entry: {error}"))?;
            self.multi_links.push(link);
            let prog_fd = {
                let shared = self.loads.get_mut("shared").expect("shared load");
                let ret: &mut aya::programs::UProbe = shared
                    .bpf
                    .program_mut("p11_bank_return")
                    .ok_or_else(|| anyhow::anyhow!("no such program"))?
                    .try_into()?;
                ret.load_multi()?;
                ret.fd()?.as_fd().as_raw_fd()
            };
            let link =
                scopekit_uprobe_multi::attach_group(prog_fd, pid, &fixture, &[offset], &[0], true)
                    .map_err(|error| anyhow::anyhow!("multi link direct return: {error}"))?;
            self.multi_links.push(link);
            return Ok(());
        }
        let shared = self.loads.get_mut("shared").expect("shared load");
        let probe: &mut aya::programs::UProbe = shared
            .bpf
            .program_mut(entry)
            .ok_or_else(|| anyhow::anyhow!("no such program"))?
            .try_into()?;
        // No load here either: the entry is already loaded (see
        // above); aya attaches a link over its fd.
        let point = aya::programs::uprobe::UProbeAttachPoint {
            location: aya::programs::uprobe::UProbeAttachLocation::Symbol(TARGET_SYMBOL),
            cookie: Some(COOKIE_SINGLES),
        };
        probe.attach(
            [point],
            &fixture,
            aya::programs::uprobe::UProbeScope::AllProcesses,
        )?;
        let ret: &mut aya::programs::UProbe = shared
            .bpf
            .program_mut("p11_bank_return")
            .ok_or_else(|| anyhow::anyhow!("no such program"))?
            .try_into()?;
        ret.load()?;
        let point = aya::programs::uprobe::UProbeAttachPoint {
            location: aya::programs::uprobe::UProbeAttachLocation::Symbol(TARGET_SYMBOL),
            cookie: None,
        };
        ret.attach(
            [point],
            &fixture,
            aya::programs::uprobe::UProbeScope::AllProcesses,
        )?;
        Ok(())
    }

    /// Attach the entry dispatcher and the return path for one backend.
    /// Multi loads 48-typed and links through real multi links (the
    /// product's twins do the same: 48 load at `src/attach.rs:5572`,
    /// raw fd at `:3645`, pid at `:3664`, group links at `:6619` over
    /// `scopekit_uprobe_multi` with attach_type 48 at
    /// `crates/shared/scopekit-uprobe-multi/src/lib.rs:248`); aya attach would take the
    /// singles perf-event path for these plain sections and fail.
    pub fn attach_entry(&mut self, backend: Backend) -> anyhow::Result<()> {
        anyhow::ensure!(
            backend == self.backend,
            "attaching {backend:?} on a {:?} driver: refused (one backend per driver keeps one attach type per program array)",
            self.backend
        );
        let fixture = self.fixture.clone();
        if backend == Backend::Multi {
            let offset = fixture_symbol_file_offset(&fixture, TARGET_SYMBOL)?;
            let pid =
                crate::attach::multi_link_pid(aya::programs::uprobe::UProbeScope::AllProcesses);
            let prog_fd = {
                let shared = self.loads.get_mut("shared").expect("shared load");
                let probe: &mut aya::programs::UProbe = shared
                    .bpf
                    .program_mut("p11_bank_disp_enter_multi")
                    .ok_or_else(|| anyhow::anyhow!("no such program"))?
                    .try_into()?;
                probe.load_multi()?;
                probe.fd()?.as_fd().as_raw_fd()
            };
            let link = scopekit_uprobe_multi::attach_group(
                prog_fd,
                pid,
                &fixture,
                &[offset],
                &[COOKIE_MULTI],
                false,
            )
            .map_err(|error| anyhow::anyhow!("multi link dispatcher: {error}"))?;
            self.multi_links.push(link);
            let prog_fd = {
                let shared = self.loads.get_mut("shared").expect("shared load");
                let ret: &mut aya::programs::UProbe = shared
                    .bpf
                    .program_mut("p11_bank_return")
                    .ok_or_else(|| anyhow::anyhow!("no such program"))?
                    .try_into()?;
                ret.load_multi()?;
                ret.fd()?.as_fd().as_raw_fd()
            };
            let link =
                scopekit_uprobe_multi::attach_group(prog_fd, pid, &fixture, &[offset], &[0], true)
                    .map_err(|error| anyhow::anyhow!("multi link return: {error}"))?;
            self.multi_links.push(link);
            return Ok(());
        }
        let shared = self.loads.get_mut("shared").expect("shared load");
        let probe: &mut aya::programs::UProbe = shared
            .bpf
            .program_mut("p11_bank_disp_enter")
            .ok_or_else(|| anyhow::anyhow!("no such program"))?
            .try_into()?;
        probe.load()?;
        let point = aya::programs::uprobe::UProbeAttachPoint {
            location: aya::programs::uprobe::UProbeAttachLocation::Symbol(TARGET_SYMBOL),
            cookie: Some(COOKIE_SINGLES),
        };
        probe.attach(
            [point],
            &fixture,
            aya::programs::uprobe::UProbeScope::AllProcesses,
        )?;
        let ret: &mut aya::programs::UProbe = shared
            .bpf
            .program_mut("p11_bank_return")
            .ok_or_else(|| anyhow::anyhow!("no such program"))?
            .try_into()?;
        ret.load()?;
        let point = aya::programs::uprobe::UProbeAttachPoint {
            location: aya::programs::uprobe::UProbeAttachLocation::Symbol(TARGET_SYMBOL),
            cookie: None,
        };
        ret.attach(
            [point],
            &fixture,
            aya::programs::uprobe::UProbeScope::AllProcesses,
        )?;
        Ok(())
    }

    /// Attach the directly-attached reference probe (no dispatcher).
    /// Multi loads 48-typed and links through a real multi link (same
    /// product path as the entry dispatcher above).
    pub fn attach_ref(&mut self, backend: Backend, cookie: u64) -> anyhow::Result<()> {
        anyhow::ensure!(
            backend == self.backend,
            "attaching {backend:?} ref on a {:?} driver: refused (one backend per driver keeps one attach type per program array)",
            self.backend
        );
        let fixture = self.fixture.clone();
        if backend == Backend::Multi {
            let offset = fixture_symbol_file_offset(&fixture, TARGET_SYMBOL)?;
            let pid =
                crate::attach::multi_link_pid(aya::programs::uprobe::UProbeScope::AllProcesses);
            let prog_fd = {
                let shared = self.loads.get_mut("shared").expect("shared load");
                let probe: &mut aya::programs::UProbe = shared
                    .bpf
                    .program_mut("p11_bank_ref_entry")
                    .ok_or_else(|| anyhow::anyhow!("no such program"))?
                    .try_into()?;
                probe.load_multi()?;
                probe.fd()?.as_fd().as_raw_fd()
            };
            let link = scopekit_uprobe_multi::attach_group(
                prog_fd,
                pid,
                &fixture,
                &[offset],
                &[cookie],
                false,
            )
            .map_err(|error| anyhow::anyhow!("multi link ref: {error}"))?;
            self.multi_links.push(link);
            return Ok(());
        }
        let shared = self.loads.get_mut("shared").expect("shared load");
        let probe: &mut aya::programs::UProbe = shared
            .bpf
            .program_mut("p11_bank_ref_entry")
            .ok_or_else(|| anyhow::anyhow!("no such program"))?
            .try_into()?;
        probe.load()?;
        let point = aya::programs::uprobe::UProbeAttachPoint {
            location: aya::programs::uprobe::UProbeAttachLocation::Symbol(TARGET_SYMBOL),
            cookie: Some(cookie),
        };
        probe.attach(
            [point],
            &fixture,
            aya::programs::uprobe::UProbeScope::AllProcesses,
        )?;
        Ok(())
    }

    /// Attach the birth dispatcher to `task_newtask`.
    pub fn attach_birth(&mut self) -> anyhow::Result<()> {
        let shared = self.loads.get_mut("shared").expect("shared load");
        let probe: &mut aya::programs::BtfTracePoint = shared
            .bpf
            .program_mut("p11_bank_disp_birth")
            .ok_or_else(|| anyhow::anyhow!("no such program"))?
            .try_into()?;
        let btf = aya::Btf::from_sys_fs()?;
        probe.load("task_newtask", &btf)?;
        probe.attach()?;
        Ok(())
    }

    /// Attach the exec cover to `exec_mm_release`.
    pub fn attach_exec(&mut self) -> anyhow::Result<()> {
        let shared = self.loads.get_mut("shared").expect("shared load");
        let probe: &mut aya::programs::FEntry = shared
            .bpf
            .program_mut("p11_bank_exec_cover")
            .ok_or_else(|| anyhow::anyhow!("no such program"))?
            .try_into()?;
        let btf = aya::Btf::from_sys_fs()?;
        probe.load("exec_mm_release", &btf)?;
        probe.attach()?;
        Ok(())
    }

    /// Load the query cover in one load (attached fresh for every run).
    /// Multi-load cells load it in the bank load owning the slot under
    /// test: task-storage and continuity maps are per-load, so the
    /// shared load's copies cannot see that slot's cookies.
    pub fn load_query_in(&mut self, key: &str) -> anyhow::Result<()> {
        if self.query_loaded.contains(key) {
            return Ok(());
        }
        let load = self.loads.get_mut(key).expect("query load present");
        let probe: &mut aya::programs::Iter = load
            .bpf
            .program_mut("p11_bank_query_cover")
            .ok_or_else(|| anyhow::anyhow!("no such program"))?
            .try_into()?;
        let btf = aya::Btf::from_sys_fs()?;
        probe.load("task", &btf)?;
        self.query_loaded.insert(key.to_string());
        Ok(())
    }

    /// Load the query cover in the shared load (single-load cells).
    pub fn load_query(&mut self) -> anyhow::Result<()> {
        self.load_query_in("shared")
    }

    /// Load the query cover in a slot's bank load (multi-load cells).
    pub fn load_query_slot(&mut self, slot: u32) -> anyhow::Result<()> {
        let key = self.bank_load_key(slot).to_string();
        self.load_query_in(&key)
    }

    fn shared(&self) -> &BankLoad {
        self.loads.get("shared").expect("shared load")
    }

    fn bank_load_key(&self, slot: u32) -> &str {
        self.slot_load[slot as usize]
            .as_deref()
            .expect("slot has a bank load")
    }

    /// Read `BANK_SELECT`.
    pub fn select(&self) -> anyhow::Result<BankSelect> {
        Ok(decode_select(&self.shared().array("BANK_SELECT", 0)?))
    }

    /// Read one bank's `BANK_GATE` word (must be zero outside a call).
    pub fn gate(&self, slot: u32) -> anyhow::Result<u64> {
        let raw: [u8; 8] = self.shared().array("BANK_GATE", slot)?;
        Ok(u64::from_ne_bytes(raw))
    }

    /// Pre-take `refs` gate refs on one bank (N5 dispatcher-off leg,
    /// R-47): the directly attached entry releases one ref per call
    /// without a dispatcher taking them, so the leg takes its run's
    /// releases up front and asserts the gate ends back at 0. Never
    /// negative, never wrapped; verified by read-back.
    pub fn pre_take_gate(&mut self, slot: u32, refs: u64) -> anyhow::Result<()> {
        let shared = self.loads.get_mut("shared").expect("shared load");
        shared.array_set("BANK_GATE", slot, refs.to_ne_bytes())?;
        let back: [u8; 8] = shared.array("BANK_GATE", slot)?;
        anyhow::ensure!(
            u64::from_ne_bytes(back) == refs,
            "gate {slot} pre-take read back"
        );
        Ok(())
    }

    /// Read one attribution row (slots 0/1 banks, 2 reference).
    pub fn account(&self, slot: u32) -> anyhow::Result<BankAccount> {
        Ok(decode_account(
            &self.shared().array("IMAGE_BANK_ACCOUNT", slot)?,
        ))
    }

    /// Read one bank's ticket control.
    pub fn control(&self, slot: u32) -> anyhow::Result<BankControl> {
        let name = if slot == 0 {
            "COOKIE_CTL"
        } else {
            "COOKIE_CTL_B"
        };
        let key = self.bank_load_key(slot).to_string();
        let load = self.loads.get(&key).expect("bank load present");
        Ok(decode_control(&load.array(name, 0)?))
    }

    fn start_key(pid_tgid: u64) -> [u8; 16] {
        let mut key = [0u8; 16];
        put_u64(&mut key, 0, pid_tgid);
        key
    }

    /// Read one START row, if present.
    pub fn start_row(&self, pid_tgid: u64) -> anyhow::Result<Option<[u8; START_SIZE]>> {
        self.shared().hash_get("START", &Self::start_key(pid_tgid))
    }

    /// Delete one START row (the N13 omitted-route injection).
    pub fn delete_start_row(&mut self, pid_tgid: u64) -> anyhow::Result<()> {
        let shared = self.loads.get_mut("shared").expect("shared load");
        shared.hash_remove::<16, START_SIZE>("START", &Self::start_key(pid_tgid))
    }

    /// All START rows whose route names `slot` (live calls per bank).
    pub fn start_rows_for_slot(&self, slot: u32) -> anyhow::Result<Vec<(u64, [u8; START_SIZE])>> {
        let map = self.shared().bpf.map("START").expect("START present");
        let hash = aya::maps::HashMap::<_, [u8; 16], [u8; START_SIZE]>::try_from(map)?;
        let mut rows = Vec::new();
        for entry in hash.iter() {
            let (key, value) = entry?;
            let route = u64_at(&value, ROUTE_OFF);
            if route & ROUTE_VALID == 0 {
                continue;
            }
            let bank = if route & ROUTE_BANK == 0 { 0 } else { 1 };
            if bank == slot {
                rows.push((u64_at(&key, 0), value));
            }
        }
        Ok(rows)
    }

    /// Publish query row 0 (this run's bank incarnations) plus requests.
    pub fn query_publish(
        &mut self,
        generation: u64,
        inc_a: u64,
        inc_b: u64,
        requests: &[(u64, u32, u64, u64)],
    ) -> anyhow::Result<()> {
        let mut row0 = [0u8; 24];
        put_u64(&mut row0, 0, 0);
        put_u64(&mut row0, 8, inc_a);
        put_u64(&mut row0, 16, inc_b);
        let shared = self.loads.get_mut("shared").expect("shared load");
        shared.hash_insert("IMAGE_QUERY_REQUESTS", &[0u8; 8], row0)?;
        for (index, (cookie, bank, inc, row)) in requests.iter().enumerate() {
            let _ = index;
            let key = cookie | ((*bank as u64) << 32);
            let slot = (row & ROW_INDEX_MASK)
                | ((*bank as u64) << ROW_BANK_BIT)
                | (inc << ROW_INCARNATION_SHIFT);
            let mut request = [0u8; 24];
            put_u64(&mut request, 0, generation);
            put_u64(&mut request, 8, *cookie);
            put_u64(&mut request, 16, slot);
            shared.hash_insert("IMAGE_QUERY_REQUESTS", &key.to_ne_bytes(), request)?;
        }
        let mut control = [0u8; 56];
        put_u64(&mut control, 0, generation);
        put_u64(&mut control, 8, monotonic_ns()? + 30_000_000_000);
        put_u64(&mut control, 16, 65536);
        put_u64(&mut control, 24, requests.len() as u64);
        shared.array_set("IMAGE_QUERY_CTL", 0, control)?;
        Ok(())
    }

    /// Run the iterator once in one load; returns data plus the END row.
    pub fn query_run_in(&mut self, key: &str) -> anyhow::Result<Vec<QueryRow>> {
        anyhow::ensure!(self.query_loaded.contains(key), "query cover not loaded");
        let load = self.loads.get_mut(key).expect("query load present");
        let probe: &mut aya::programs::Iter = load
            .bpf
            .program_mut("p11_bank_query_cover")
            .ok_or_else(|| anyhow::anyhow!("no such program"))?
            .try_into()?;
        let link_id = probe.attach()?;
        let link = probe.take_link(link_id)?;
        let mut file = link.into_file()?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let (rows, rest) = bytes.as_chunks::<40>();
        anyhow::ensure!(rest.is_empty(), "query rows are 40 bytes");
        Ok(rows.iter().map(decode_row).collect())
    }

    /// Run the iterator once in the shared load (single-load cells).
    pub fn query_run(&mut self) -> anyhow::Result<Vec<QueryRow>> {
        self.query_run_in("shared")
    }

    /// Run the iterator once in a slot's bank load (multi-load cells).
    pub fn query_run_slot(&mut self, slot: u32) -> anyhow::Result<Vec<QueryRow>> {
        let key = self.bank_load_key(slot).to_string();
        self.query_run_in(&key)
    }

    /// Read back the query control (visits/emitted/failed accounting).
    pub fn query_control(&self) -> anyhow::Result<[u64; 7]> {
        let raw: [u8; 56] = self.shared().array("IMAGE_QUERY_CTL", 0)?;
        Ok([
            u64_at(&raw, 0),
            u64_at(&raw, 8),
            u64_at(&raw, 16),
            u64_at(&raw, 24),
            u64_at(&raw, 32),
            u64_at(&raw, 40),
            u64_at(&raw, 48),
        ])
    }

    /// Kernel map id for A-prime inequality asserts.
    pub fn bank_map_id(&self, slot: u32, name: &str) -> anyhow::Result<u32> {
        let key = self.bank_load_key(slot).to_string();
        self.loads
            .get(&key)
            .expect("bank load present")
            .map_id(name)
    }

    /// Kernel map and program ids owned by one bank load, for the
    /// rollover reclaim watch: every map in the load except the
    /// shared pins (which legitimately survive a reclaim), plus the
    /// slot's two bank programs. A reclaimed load must leave none
    /// of these behind. The program census enumerates every loaded
    /// program and pins the set to exactly those two, so a third
    /// loaded program fails loudly instead of going unwatched.
    pub fn bank_load_objects(&self, slot: u32) -> anyhow::Result<BankLoadObjects> {
        let key = self.bank_load_key(slot);
        let load = self.loads.get(key).expect("bank load present");
        let names: Vec<String> = load.bpf.maps().map(|(name, _)| name.to_string()).collect();
        let mut maps = Vec::new();
        for name in &names {
            if SHARED_PIN_MAPS.contains(&name.as_str()) {
                continue;
            }
            maps.push((name.clone(), load.map_id(name)?));
        }
        maps.sort();
        let mut progs = Vec::new();
        for (name, program) in load.bpf.programs() {
            match program.info() {
                Ok(info) => progs.push((name.to_string(), info.id())),
                Err(aya::programs::ProgramError::NotLoaded) => {}
                Err(error) => return Err(error.into()),
            }
        }
        progs.sort();
        Self::check_bank_program_set(
            slot,
            &progs
                .iter()
                .map(|(name, _)| name.clone())
                .collect::<Vec<_>>(),
        )?;
        Ok(BankLoadObjects { maps, progs })
    }

    /// The loaded-program contract for one bank load's reclaim watch:
    /// exactly the slot's entry and birth programs, nothing else. A
    /// third loaded program (e.g. a query cover loaded into the slot
    /// before the census) fails loudly instead of going unwatched.
    fn check_bank_program_set(slot: u32, loaded: &[String]) -> anyhow::Result<()> {
        let mut got = loaded.to_vec();
        got.sort();
        let mut expected = vec![
            Self::entry_prog(slot).to_string(),
            Self::birth_prog(slot).to_string(),
        ];
        expected.sort();
        anyhow::ensure!(
            got == expected,
            "bank load {slot} holds programs {got:?}, want exactly {expected:?}"
        );
        Ok(())
    }

    /// Memlock bytes for the shared proof maps (select/gate/arrays/account).
    pub fn shared_memlock(&self) -> anyhow::Result<u64> {
        let mut total = 0;
        for name in [
            "BANK_SELECT",
            "BANK_GATE",
            "BANK_PROGS_SINGLES",
            "BANK_PROGS_MULTI",
            "BANK_PROGS_BIRTH",
            "IMAGE_BANK_ACCOUNT",
        ] {
            total += self.shared().map_memlock(name)?;
        }
        Ok(total)
    }

    /// Count the proof-owned maps in the shared load (N4: exactly 10).
    pub fn proof_map_count(&self) -> usize {
        PROOF_MAP_NAMES
            .iter()
            .filter(|name| self.shared().bpf.map(name).is_some())
            .count()
    }

    /// Run the fixture to completion, capturing stdout.
    pub fn run_simple(&self, args: &[&str]) -> anyhow::Result<std::process::Output> {
        run_fixture_once(&self.fixture, args)
    }

    /// Spawn the fixture with a piped control channel.
    pub fn spawn_controlled(&self, args: &[&str]) -> anyhow::Result<ControlledChild> {
        let mut child = Command::new(&self.fixture)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .die_with_parent()
            .spawn()?;
        let stdin = child.stdin.take().expect("piped stdin");
        let stdout = child.stdout.take().expect("piped stdout");
        Ok(ControlledChild {
            child,
            stdin: Some(stdin),
            stdout,
            pending: Vec::new(),
        })
    }
}
