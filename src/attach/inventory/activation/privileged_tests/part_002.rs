use fixtures::{budget, caller_budget, window};

pub(in crate::attach::inventory) struct OwnedFixture {
    _directory: tempfile::TempDir,
    pub(in crate::attach::inventory) path: PathBuf,
    pins: PinnedObjects,
    pub(in crate::attach::inventory) plan: AttachPlan,
    expected_key: ObjectKey,
    pub(in crate::attach::inventory) expected_sha256: String,
    expected_abi: ElfAbi,
}

/// Largest owned-fixture endpoint count: the biggest controller-owned live
/// selector N (L-T7-5 boundary at 8192; includes L-T7-3 4097, the historical
/// L-T7-4 6530 control, and the actual private positive at 6531).
/// The Inventory path is parametric in N (budget to u32 capacity to
/// `map_max_entries`), so this fixture bound — not a map or plan limit — is
/// what admits those cells. Anything larger is unowned and stays refused.
const OWNED_FIXTURE_MAX_ENDPOINTS: u32 = 8_192;

impl OwnedFixture {
    fn build(ia32: bool) -> Result<Self> {
        Self::build_n(ia32, 576)
    }

    pub(in crate::attach::inventory) fn build_n(ia32: bool, endpoints: u32) -> Result<Self> {
        Self::build_n_with_alias(ia32, endpoints, false)
    }

    fn build_n_with_alias(ia32: bool, endpoints: u32, alias_zero: bool) -> Result<Self> {
        let (directory, path) = Self::compile_n(ia32, endpoints, alias_zero)?;
        let file = open_object(&path).map_err(anyhow::Error::msg)?;
        let mapping = mapping_file_key(&file).map_err(anyhow::Error::msg)?;
        let elf = ElfSnapshot::read(&file).map_err(anyhow::Error::msg)?;
        ensure!(elf.abi() == if ia32 { ElfAbi::Ilp32 } else { ElfAbi::Lp64 });
        let view =
            ProcessView::open(ProcessViewId(0), std::process::id()).map_err(anyhow::Error::msg)?;
        let module = ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key: ObjectKey {
                device: Device {
                    major: mapping.device_major,
                    minor: mapping.device_minor,
                },
                inode: mapping.inode,
            },
            path: path.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: vec![],
            tables: vec![],
            interfaces: vec![],
        };
        let (pins, skipped) =
            pin_scanned_view_objects(&view, &[module], &mut CaptureWorkBudget::default())
                .map_err(anyhow::Error::msg)?;
        ensure!(
            skipped.is_empty(),
            "owned physical pin was skipped: {skipped:?}"
        );
        let summary = pins.pinned().next().context("owned physical pin")?;
        let object = summary.id;
        let expected_key = summary.key;
        let expected_sha256 = summary.sha256.to_string();
        eprintln!(
            "OWNED_PHYSICAL abi={:?} key={:?} sha256={} path={}",
            elf.abi(),
            summary.key,
            summary.sha256,
            path.display()
        );
        let mut slots = vec![];
        let mut offsets = BTreeSet::new();
        for id in 0..endpoints {
            let name = format!("owned_{id}");
            let offset = elf
                .defined_symbol(&name)
                .map_err(anyhow::Error::msg)?
                .context("owned symbol")?
                .file_offset;
            ensure!(elf.is_executable_offset(offset));
            ensure!(
                offsets.insert(offset),
                "owned fixture aliased physical offset {offset:#x}"
            );
            slots.push(Slot {
                index: id,
                descriptor_index: 0,
                object,
                object_path: path.display().to_string(),
                file_offset: offset,
                names: vec![name],
                aliased: false,
                semantics: SlotSemantics::COUNT_ONLY,
                semantic_authorized: false,
                semantic_ambiguous: false,
                fork_safe: false,
                module_ids: vec![],
            });
        }
        let inventory_budget = InventoryBudget::new(u64::from(endpoints), 8 * u64::from(endpoints))
            .map_err(anyhow::Error::msg)?;
        let plan =
            AttachPlan::from_slots_with_policy(slots, AdmissionPolicy::Inventory(inventory_budget))
                .map_err(anyhow::Error::msg)?;
        Ok(Self {
            _directory: directory,
            path,
            pins,
            plan,
            expected_key,
            expected_sha256,
            expected_abi: elf.abi(),
        })
    }

    fn compile_n(
        ia32: bool,
        endpoints: u32,
        alias_zero: bool,
    ) -> Result<(tempfile::TempDir, PathBuf)> {
        ensure!(
            (1..=OWNED_FIXTURE_MAX_ENDPOINTS).contains(&endpoints),
            "unsupported owned fixture size"
        );
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("owned.c");
        let path = directory.path().join("owned-provider");
        let mut c = String::from(
            r#"#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <limits.h>
#include <unistd.h>
#include <string.h>
#include <pthread.h>
#include <sched.h>
#include <sys/syscall.h>
static unsigned hold_id = UINT_MAX;
static unsigned hold_action = 0;
static char **exec_argv;
/* Opt-in provider-like contention (HAMMER_SHARED only): every call takes one
 * shared lock and spins inside the endpoint body, as a real provider's
 * session/token lock does, so concurrent calls overlap and block. */
static pthread_mutex_t contend_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile unsigned contend_spin;
static void hold_in_body(unsigned id) {
    unsigned spin = contend_spin;
    if (spin) {
        pthread_mutex_lock(&contend_lock);
        for (volatile unsigned i = 0; i < spin; i++) {}
        pthread_mutex_unlock(&contend_lock);
    }
    if (hold_id != id) return;
    hold_id = UINT_MAX;
    printf("BODY %u\n", id);
    char resume[16];
    if (scanf("%15s", resume) != 1) _exit(4);
    if (hold_action == 1 && !strcmp(resume, "THREAD_EXIT")) pthread_exit(NULL);
    if (hold_action == 2 && !strcmp(resume, "EXEC_THREAD")) { execv(exec_argv[0], exec_argv); _exit(5); }
    if (strcmp(resume, "RESUME")) _exit(4);
    printf("RESUMED %u\n", id);
}


"#,
        );
        c.push_str(if alias_zero {
            "#define IDENTITY_ALIAS 1\n"
        } else {
            "#define IDENTITY_ALIAS 0\n"
        });
        for id in 0..endpoints {
            c.push_str(&format!("__attribute__((noinline,used)) unsigned long owned_{id}(unsigned long x) {{ __asm__ volatile(\"\" ::: \"memory\"); hold_in_body({id}); return x + {id}; }}\n"));
        }
        if alias_zero {
            c.push_str(
                "extern __typeof__(owned_0) owned_alias_0 __attribute__((alias(\"owned_0\")));\n",
            );
            c.push_str(
                r#"typedef unsigned long CK_RV;
typedef unsigned long CK_ULONG;
typedef unsigned long CK_FLAGS;
typedef struct { unsigned char major, minor; } CK_VERSION;
typedef struct { CK_VERSION version; void *funcs[68]; } CK_FUNCTION_LIST;
typedef struct { char *pInterfaceName; void *pFunctionList; CK_FLAGS flags; } CK_INTERFACE;
__attribute__((used)) static CK_FUNCTION_LIST identity_table = {
    {2, 40}, {(void *)owned_0, (void *)owned_0}
};
__attribute__((used)) static CK_INTERFACE identity_interface = {
    "PKCS 11", &identity_table, 0
};
CK_RV C_GetFunctionList(CK_FUNCTION_LIST **list) {
    if (!list) return 7;
    *list = &identity_table;
    return 0;
}
CK_RV C_GetInterfaceList(CK_INTERFACE *list, CK_ULONG *count) {
    if (!count) return 7;
    if (!list) { *count = 1; return 0; }
    if (*count < 1) { *count = 1; return 0x150; }
    list[0] = identity_interface;
    *count = 1;
    return 0;
}
"#,
            );
        }
        c.push_str(&format!(
            "typedef unsigned long (*fn)(unsigned long);\nstatic fn const functions[{endpoints}] = {{\n",
        ));
        for id in 0..endpoints {
            c.push_str(&format!("owned_{id},\n"));
        }
        c.push_str(
            &r#"};
struct thread_work { unsigned id, calls; unsigned long sum; unsigned tid, action; };
static void *thread_call(void *data) {
    struct thread_work *work = data;
    work->tid = (unsigned)syscall(SYS_gettid);
    if (work->action) printf("WORKER %u %u\n", work->id, work->tid);
    for (unsigned n = 0; n < work->calls; n++) work->sum += functions[work->id](n);
    return NULL;
}
/* One CK_RV (0) for every call: a distinct return value per call would
 * exhaust RV_COUNTS rows by design, not by contention. The ledger counts
 * completed calls. action=1 pins the worker to CPU 0 so preempted probe
 * invocations share that CPU with other invocations of the same program. */
static void *hammer_shared_call(void *data) {
    struct thread_work *work = data;
    if (work->action) {
        cpu_set_t one; CPU_ZERO(&one); CPU_SET(0, &one);
        if (pthread_setaffinity_np(pthread_self(), sizeof(one), &one)) return NULL;
    }
    for (unsigned n = 0; n < work->calls; n++) work->sum += 1 + functions[0](0);
    return NULL;
}
static void *hammer_call(void *data) {
    struct thread_work *work = data;
    for (unsigned n = 0; n < work->calls; n++) work->sum += functions[work->id](0);
    return NULL;
}
int main(int argc, char **argv) {
    if (argc < 1 || argc > 2 || (argc == 2 && strcmp(argv[1], "GO_REQUIRED"))) return 2;
    int go = argc == 1;
    exec_argv = argv;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("READY %ld\n", (long)getpid());
    char command[16]; unsigned id, calls;
    while (scanf("%15s", command) == 1) {
        if (!strcmp(command, "GO")) {
            if (go) return 2;
            go = 1; printf("GO %ld\n", (long)getpid()); continue;
        }
        if (!go && strcmp(command, "EXIT")) return 8;
        if (!strcmp(command, "EXIT")) return 0;
        if (!strcmp(command, "EXEC")) { execv(argv[0], argv); return 5; }
        if (!strcmp(command, "RETURN")) {
            unsigned long input;
            if (scanf("%u %lu", &id, &input) != 2 || id >= 576) return 2;
#if IDENTITY_ALIAS
            if (id != 0) return 2;
            unsigned long rv = ((unsigned long (*)(unsigned long))identity_table.funcs[0])(input);
#else
            unsigned long rv = functions[id](input);
#endif
            printf("RETURNED %u %lu %lu\n", id, input, rv); continue;
        }
        if (!strcmp(command, "RETURN_ALIAS")) {
#if IDENTITY_ALIAS
            unsigned long input;
            if (scanf("%u %lu", &id, &input) != 2 || id != 0) return 2;
            unsigned long rv = ((unsigned long (*)(unsigned long))identity_table.funcs[1])(input);
            printf("RETURNED_ALIAS %u %lu %lu\n", id, input, rv); continue;
#else
            return 2;
#endif
        }
        if (!strcmp(command, "ARM")) {
            if (scanf("%u", &id) != 1 || id >= 576) return 2;
            hold_id = id; printf("ARMED %u\n", id); continue;
        }
        if (!strcmp(command, "ABANDON") || !strcmp(command, "NONLEADER_EXEC")) {
            if (scanf("%u", &id) != 1 || id >= 576) return 2;
            int abandon = !strcmp(command, "ABANDON");
            hold_id = id; hold_action = abandon ? 1 : 2;
            struct thread_work work = {id, 1, 0, 0, hold_action}; pthread_t worker;
            printf("THREAD_START %u 1\n", id);
            if (pthread_create(&worker, NULL, thread_call, &work)) return 6;
            if (pthread_join(worker, NULL)) return 7;
            if (abandon) { hold_action = 0; printf("ABANDONED %u %u\n", id, work.tid); continue; }
            return 9;
        }
        if (!strcmp(command, "HAMMER_SHARED")) {
            unsigned threads, percalls, spin, pin;
            if (scanf("%u %u %u %u", &threads, &percalls, &spin, &pin) != 4 || threads < 1 || threads > 64 || percalls < 1 || percalls > 10000000 || spin > 100000 || pin > 1) return 2;
            printf("HAMMER_SHARED_START %u %u %u %u\n", threads, percalls, spin, pin);
            contend_spin = spin;
            struct thread_work works[64]; pthread_t workers[64];
            for (unsigned t = 0; t < threads; t++) {
                works[t].id = 0; works[t].calls = percalls; works[t].sum = 0; works[t].tid = 0; works[t].action = pin;
                if (pthread_create(&workers[t], NULL, hammer_shared_call, &works[t])) return 6;
            }
            unsigned long total = 0;
            for (unsigned t = 0; t < threads; t++) {
                if (pthread_join(workers[t], NULL)) return 7;
                total += works[t].sum;
            }
            contend_spin = 0;
            printf("HAMMER_SHARED_DONE %u %u %lu\n", threads, percalls, total);
            continue;
        }
        if (!strcmp(command, "HAMMER")) {
            unsigned threads, percalls;
            if (scanf("%u %u", &threads, &percalls) != 2 || threads < 1 || threads > 64 || percalls < 1 || percalls > 10000000) return 2;
            printf("HAMMER_START %u %u\n", threads, percalls);
            struct thread_work works[64]; pthread_t workers[64];
            for (unsigned t = 0; t < threads; t++) {
                works[t].id = t; works[t].calls = percalls; works[t].sum = 0; works[t].tid = 0; works[t].action = 0;
                if (pthread_create(&workers[t], NULL, hammer_call, &works[t])) return 6;
            }
            unsigned long total = 0;
            for (unsigned t = 0; t < threads; t++) {
                if (pthread_join(workers[t], NULL)) return 7;
                total += works[t].sum;
            }
            printf("HAMMER_DONE %u %u %lu\n", threads, percalls, total);
            continue;
        }
        if (!strcmp(command, "FANOUT")) {
            unsigned threads, percalls;
            if (scanf("%u %u", &threads, &percalls) != 2 || threads < 1 || threads > 64 || threads > 576 || percalls < 1 || percalls > 1000000) return 2;
            printf("FANOUT_START %u %u\n", threads, percalls);
            struct thread_work works[64]; pthread_t workers[64];
            for (unsigned t = 0; t < threads; t++) {
                works[t].id = t; works[t].calls = percalls; works[t].sum = 0; works[t].tid = 0; works[t].action = 0;
                if (pthread_create(&workers[t], NULL, thread_call, &works[t])) return 6;
            }
            unsigned long total = 0;
            for (unsigned t = 0; t < threads; t++) {
                if (pthread_join(workers[t], NULL)) return 7;
                total += works[t].sum;
            }
            printf("FANOUT_DONE %u %u %lu\n", threads, percalls, total);
            continue;
        }
        int thread = !strcmp(command, "THREAD");
        if (!thread && strcmp(command, "CALL")) return 2;
        if (scanf("%u %u", &id, &calls) != 2 || id >= 576 || calls > 1000000) return 2;
        if (thread) {
            struct thread_work work = {id, calls, 0, 0, 0}; pthread_t worker;
            printf("THREAD_START %u %u\n", id, calls);
            if (pthread_create(&worker, NULL, thread_call, &work)) return 6;
            if (pthread_join(worker, NULL)) return 7;
            printf("THREAD_DONE %u %u %lu %u\n", id, calls, work.sum, work.tid);
        } else {
            printf("START %u %u\n", id, calls);
            unsigned long sum = 0;
            for (unsigned n = 0; n < calls; n++) sum += functions[id](n);
            printf("DONE %u %u %lu\n", id, calls, sum);
        }
    }

    return 3;
}
"#
            .replace("576", &endpoints.to_string()),
        );
        std::fs::write(&source, c)?;
        let mut compiler = Command::new("cc");
        compiler.args([
            "-O0",
            "-fno-inline",
            "-fno-pie",
            "-no-pie",
            "-rdynamic",
            "-pthread",
        ]);
        if ia32 {
            compiler.arg("-m32");
        }
        let output = compiler.arg(&source).arg("-o").arg(&path).output()?;
        ensure!(
            output.status.success(),
            "owned fixture compiler failed (ia32={ia32}): {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok((directory, path))
    }

    fn targets(&self) -> Result<InventoryTargets> {
        InventoryTargets::from_plan(&self.plan, &self.pins)
    }
    pub(in crate::attach::inventory) fn spawn(&self) -> Result<OwnedCaller> {
        self.spawn_inner(false)
    }

    fn spawn_gated(&self) -> Result<OwnedCaller> {
        self.spawn_inner(true)
    }

    fn spawn_inner(&self, gated: bool) -> Result<OwnedCaller> {
        let caller = OwnedCaller::spawn_inner(&self.path, gated)?;
        self.assert_caller_identity(&caller)?;
        Ok(caller)
    }

    fn assert_caller_identity(&self, caller: &OwnedCaller) -> Result<()> {
        let executable = open_object(&PathBuf::from(format!("/proc/{}/exe", caller.child.id())))
            .map_err(anyhow::Error::msg)?;
        let mapping = mapping_file_key(&executable).map_err(anyhow::Error::msg)?;
        let key = ObjectKey {
            device: Device {
                major: mapping.device_major,
                minor: mapping.device_minor,
            },
            inode: mapping.inode,
        };
        let inspected = inspect_file(&executable).map_err(anyhow::Error::msg)?;
        ensure!(
            key == self.expected_key,
            "owned caller executes a different physical object"
        );
        ensure!(
            inspected.identity.sha256.as_deref() == Some(self.expected_sha256.as_str()),
            "owned caller digest differs from pinned target"
        );
        ensure!(
            inspected.abi == self.expected_abi,
            "owned caller ABI differs from pinned target"
        );
        eprintln!(
            "OWNED_CALLER pid={} key={key:?} sha256={} abi={:?}",
            caller.child.id(),
            self.expected_sha256,
            inspected.abi
        );
        Ok(())
    }
}

struct Task4IdentityFixture {
    fixture: OwnedFixture,
    copy_path: PathBuf,
    original_slot: u32,
    copy_slot: u32,
    original_caller: Option<OwnedCaller>,
    copy_caller: Option<OwnedCaller>,
    views: [ProcessView; 2],
    retained_checks: std::cell::RefCell<[[bool; 3]; 2]>,
}

impl Task4IdentityFixture {
    fn build(policy: AdmissionPolicy) -> Result<Self> {
        let (directory, path) = OwnedFixture::compile_n(false, 1, true)?;
        let original_elf = open_object(&path).map_err(anyhow::Error::msg)?;
        let snapshot = ElfSnapshot::read(&original_elf).map_err(anyhow::Error::msg)?;
        let original_offset = snapshot
            .defined_symbol("owned_0")
            .map_err(anyhow::Error::msg)?
            .context("owned_0")?
            .file_offset;
        let alias_offset = snapshot
            .defined_symbol("owned_alias_0")
            .map_err(anyhow::Error::msg)?
            .context("owned_alias_0")?
            .file_offset;
        ensure!(original_offset == alias_offset && snapshot.is_executable_offset(original_offset));
        let copy_path = directory.path().join("owned-provider-copy");
        // Through the shared waited-child writer: an in-process copy would
        // hold the destination open for writing across concurrent forks, and
        // the copy is exec'd below.
        copy_executable_via_waited_child(&path, &copy_path);
        let copy_elf = open_object(&copy_path).map_err(anyhow::Error::msg)?;
        let copy_snapshot = ElfSnapshot::read(&copy_elf).map_err(anyhow::Error::msg)?;
        let copy_offset = copy_snapshot
            .defined_symbol("owned_0")
            .map_err(anyhow::Error::msg)?
            .context("copy owned_0")?
            .file_offset;
        ensure!(copy_offset == original_offset);
        let original_bytes = std::fs::read(&path)?;
        let copy_bytes = std::fs::read(&copy_path)?;
        let expected_sha256 = task4_hash(&original_bytes);
        ensure!(
            original_bytes == copy_bytes && task4_hash(&copy_bytes) == expected_sha256,
            "same-byte identity control changed ELF bytes"
        );
        let original_meta = std::fs::metadata(&path)?;
        let copy_meta = std::fs::metadata(&copy_path)?;
        ensure!(
            (original_meta.dev(), original_meta.ino()) != (copy_meta.dev(), copy_meta.ino()),
            "same-byte identity copy reused live inode"
        );
        let original_caller = OwnedCaller::spawn_inner(&path, true)?;
        let copy_caller = OwnedCaller::spawn_inner(&copy_path, true)?;
        let views = [
            ProcessView::open(ProcessViewId(1), original_caller.child.id())
                .map_err(anyhow::Error::msg)?,
            ProcessView::open(ProcessViewId(2), copy_caller.child.id())
                .map_err(anyhow::Error::msg)?,
        ];
        let hooks = crate::discovery::hooks::HookRegistry::builtin();
        let mut work = CaptureWorkBudget::default();
        let mut pins = PinnedObjects::empty();
        let mut modules = Vec::with_capacity(2);
        for (caller, view, hint, offset) in [
            (&original_caller, &views[0], &path, original_offset),
            (&copy_caller, &views[1], &copy_path, copy_offset),
        ] {
            ensure!(caller.child.id() == view.pid() && view.still_the_same());
            let hints = [hint.clone()];
            let scan = scan_process_view(
                &ScanRequest {
                    pid: view.pid(),
                    hints: &hints,
                    hooks: &hooks,
                },
                view,
                &mut work,
            )
            .map_err(anyhow::Error::msg)?;
            let ScanOutcome::Scanned {
                modules: scanned,
                skipped,
                ..
            } = scan
            else {
                bail!("identity production scan was unavailable");
            };
            ensure!(skipped.is_empty(), "identity scan skipped: {skipped:?}");
            ensure!(scanned.len() == 1 && scanned[0].path == hint.display().to_string());
            let module = &scanned[0];
            ensure!(module.view == view.id() && module.decoder_abi == Some(ElfAbi::Lp64));
            ensure!(module.tables.len() == 1 && module.tables[0].version == (2, 40));
            ensure!(module.tables[0].null_entries.len() == 66);
            let entries = &module.tables[0].entries;
            ensure!(
                entries.len() == 2
                    && entries[0].name == "C_Initialize"
                    && entries[1].name == "C_Finalize"
                    && entries.iter().all(|entry| entry.file_offset == offset)
            );
            ensure!(module.interfaces.iter().any(|interface| {
                interface.name_class == "exact_standard" && interface.table == Some(0)
            }));
            let (local, skipped) =
                pin_scanned_view_objects(view, &scanned, &mut work).map_err(anyhow::Error::msg)?;
            ensure!(skipped.is_empty(), "identity pins skipped: {skipped:?}");
            ensure!(
                pins.absorb(local).is_empty(),
                "identity pin absorption ambiguous"
            );
            modules.extend(scanned);
        }
        let (reconciled, skipped) = bind_scanned_modules(&modules, &mut pins);
        ensure!(
            skipped.is_empty() && reconciled.len() == 2,
            "identity bind incomplete: {skipped:?}"
        );
        ensure!(
            views.iter().all(ProcessView::still_the_same),
            "identity child changed after production scans"
        );
        let plan = crate::plan::build_from_sources_for_policy(&reconciled, &[], &pins, policy);
        ensure!(
            plan.slots.len() == 2,
            "identity planner collapsed distinct inodes"
        );
        let original_id = reconciled[0].object;
        let copy_id = reconciled[1].object;
        ensure!(original_id != copy_id);
        let original_slot = plan
            .slots
            .iter()
            .find(|slot| slot.object == original_id)
            .context("original physical target omitted")?;
        let copy_slot = plan
            .slots
            .iter()
            .find(|slot| slot.object == copy_id)
            .context("same-byte distinct-inode physical target omitted")?;
        ensure!(
            original_slot.file_offset == original_offset
                && original_slot.aliased
                && original_slot.names == ["C_Finalize", "C_Initialize"]
                && copy_slot.file_offset == copy_offset
                && copy_slot.aliased
                && copy_slot.names == ["C_Finalize", "C_Initialize"],
            "identity plan lost alias or distinct-inode facts"
        );
        let (original_slot, copy_slot) = (original_slot.index, copy_slot.index);
        ensure!((original_slot, copy_slot) == (0, 1));
        let original_pin = pins.summary(original_id).context("original live pin")?;
        let copy_pin = pins.summary(copy_id).context("copy live pin")?;
        ensure!(
            original_pin.key != copy_pin.key
                && original_pin.sha256 == expected_sha256
                && copy_pin.sha256 == expected_sha256
        );
        let expected_key = original_pin.key;
        let fixture = OwnedFixture {
            _directory: directory,
            path,
            pins,
            plan,
            expected_key,
            expected_sha256,
            expected_abi: ElfAbi::Lp64,
        };
        Ok(Self {
            fixture,
            copy_path,
            original_slot,
            copy_slot,
            original_caller: Some(original_caller),
            copy_caller: Some(copy_caller),
            views,
            retained_checks: std::cell::RefCell::new([[true, false, false]; 2]),
        })
    }

    fn take_callers(&mut self) -> Result<(OwnedCaller, OwnedCaller)> {
        Ok((
            self.original_caller
                .take()
                .context("original identity caller already taken")?,
            self.copy_caller
                .take()
                .context("copy identity caller already taken")?,
        ))
    }

    fn check_views(&self, point: usize, callers: &[&OwnedCaller; 2]) -> Result<()> {
        ensure!(point < 3);
        for (index, (view, caller)) in self.views.iter().zip(callers).enumerate() {
            ensure!(
                view.id() == ProcessViewId(index as u32 + 1)
                    && view.pid() == caller.child.id()
                    && view.still_the_same(),
                "identity process view changed before checkpoint"
            );
            self.retained_checks.borrow_mut()[index][point] = true;
        }
        Ok(())
    }

    fn assert_copy_caller(&self, caller: &OwnedCaller) -> Result<()> {
        let executable = open_object(&PathBuf::from(format!("/proc/{}/exe", caller.child.id())))
            .map_err(anyhow::Error::msg)?;
        let mapping = mapping_file_key(&executable).map_err(anyhow::Error::msg)?;
        let key = ObjectKey {
            device: Device {
                major: mapping.device_major,
                minor: mapping.device_minor,
            },
            inode: mapping.inode,
        };
        let slot = &self.fixture.plan.slots[self.copy_slot as usize];
        let pinned = self
            .fixture
            .pins
            .summary(slot.object)
            .context("copy caller pin")?;
        let inspected = inspect_file(&executable).map_err(anyhow::Error::msg)?;
        ensure!(
            key == pinned.key
                && inspected.identity.sha256.as_deref()
                    == Some(self.fixture.expected_sha256.as_str())
                && inspected.abi == ElfAbi::Lp64,
            "copy caller executable differs from live pinned physical target"
        );
        eprintln!(
            "OWNED_CALLER pid={} key={key:?} sha256={} abi={:?}",
            caller.child.id(),
            self.fixture.expected_sha256,
            inspected.abi
        );
        Ok(())
    }
}

#[test]
fn task4_physical_identity_real_alias_and_same_bytes_distinct_inode() -> Result<()> {
    let inventory = InventoryBudget::new(2, 16).map_err(anyhow::Error::msg)?;
    let fixture = Task4IdentityFixture::build(AdmissionPolicy::Inventory(inventory))?;
    ensure!(fixture.original_slot != fixture.copy_slot);
    ensure!(fixture.fixture.targets()?.entries.len() == 2);
    let mut original = fixture.fixture.spawn_gated()?;
    let mut copy = OwnedCaller::spawn_inner(&fixture.copy_path, true)?;
    fixture.assert_copy_caller(&copy)?;
    let hooks = crate::discovery::hooks::HookRegistry::builtin();
    let mut work = CaptureWorkBudget::default();
    for (ordinal, (caller, path)) in [
        (&original, &fixture.fixture.path),
        (&copy, &fixture.copy_path),
    ]
    .into_iter()
    .enumerate()
    {
        let view = ProcessView::open(ProcessViewId(ordinal as u32 + 1), caller.child.id())
            .map_err(anyhow::Error::msg)?;
        let hint = [path.clone()];
        let scan = crate::discovery::scan::scan_process_view(
            &crate::discovery::scan::ScanRequest {
                pid: caller.child.id(),
                hints: &hint,
                hooks: &hooks,
            },
            &view,
            &mut work,
        )
        .map_err(anyhow::Error::msg)?;
        let crate::discovery::scan::ScanOutcome::Scanned {
            modules, skipped, ..
        } = scan
        else {
            bail!("owned identity scan unavailable");
        };
        ensure!(
            skipped.is_empty(),
            "owned identity scan skipped: {skipped:?}"
        );
        let own = modules
            .iter()
            .find(|module| module.path == path.display().to_string())
            .context("owned executable missing from production scan")?;
        ensure!(own.decoder_abi == Some(ElfAbi::Lp64));
        ensure!(
            own.tables.len() == 1,
            "owned executable lacks one real table"
        );
        ensure!(own.interfaces.iter().any(|interface| {
            interface.name_class == "exact_standard" && interface.table == Some(0)
        }));
        let entries: Vec<_> = own.tables[0]
            .entries
            .iter()
            .map(|entry| (entry.name, entry.file_offset))
            .collect();
        ensure!(
            entries.len() == 2
                && entries[0].0 == "C_Initialize"
                && entries[1].0 == "C_Finalize"
                && entries[0].1 == entries[1].1,
            "both canonical table fields must resolve to the same executable offset"
        );
    }
    original.finish()?;
    copy.finish()?;
    let detailed = Task4IdentityFixture::build(AdmissionPolicy::detailed())?;
    ensure!(detailed.original_slot != detailed.copy_slot);
    Ok(())
}

#[test]
fn task4_identity_alias_command_uses_second_table_field_after_go() -> Result<()> {
    let budget = InventoryBudget::new(2, 16).map_err(anyhow::Error::msg)?;
    let mut identity = Task4IdentityFixture::build(AdmissionPolicy::Inventory(budget))?;
    let (mut caller, mut before_go) = identity.take_callers()?;
    writeln!(before_go.input, "RETURN_ALIAS 0 0")?;
    before_go.input.flush()?;
    ensure!(
        before_go
            .pin
            .as_ref()
            .context("owned alias child pin")?
            .wait_ready(Some(Duration::from_secs(3)))?,
        "alias request before GO did not terminate the gated child"
    );
    ensure!(before_go.child.try_wait()?.is_some());
    caller.go()?;
    writeln!(caller.input, "RETURN_ALIAS 0 0")?;
    caller.input.flush()?;
    ensure!(caller.line()? == "RETURNED_ALIAS 0 0 0");
    caller.finish()?;
    Ok(())
}

pub(in crate::attach::inventory) struct OwnedCaller {
    pub(in crate::attach::inventory) child: Child,
    pub(in crate::attach::inventory) pin: Option<PidPin>,
    input: ChildStdin,
    output: ChildStdout,
    observed: Vec<String>,
}
