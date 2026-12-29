// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

/// With `LIBRARY` a provider, without it a program. The provider gives lists of
/// their own to `C_GetInterface`, one without and one with a version, made at
/// that moment: the file does not show them. The program works through
/// `C_GetFunctionList`, and forked children ask `C_GetInterface` for a version
/// and work through that. With `first` the program asked it before, without a
/// version; with `exec` each child starts another program at its end.
const FORKED_GETTER_C: &str = r#"
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

struct list { unsigned char version[8]; void *functions[68]; };
struct interface { const char *name; const void *list; unsigned long flags; };

#define TEN(M, n) M(n##0) M(n##1) M(n##2) M(n##3) M(n##4) M(n##5) M(n##6) M(n##7) M(n##8) M(n##9)
#define ALL(M) M(1) M(2) M(3) M(4) M(5) M(6) M(7) M(8) TEN(M, 1) TEN(M, 2) TEN(M, 3) TEN(M, 4) TEN(M, 5) TEN(M, 6)

#ifdef LIBRARY
static volatile int last;
#define SHOWN(n) static unsigned long f##n(void) { last = n; return 0; }
#define MADE(n) static unsigned long g##n(void) { last = 1000 + n; return 0; }
#define THIRD(n) static unsigned long h##n(void) { last = 2000 + n; return 0; }
ALL(SHOWN) ALL(MADE) ALL(THIRD)
#define FIELD(n) (void *)f##n,
#define FILL(n) made[0].functions[at] = (void *)g##n; made[1].functions[at++] = (void *)h##n;
unsigned long C_GetFunctionList(struct list **out);
/* The getter is the fourth function of a list. */
static struct list shown = { { 2, 40 }, { ALL(FIELD) } };
static struct list made[2];
static struct interface faces[2] = { { "PKCS 11", &made[0], 0 }, { "PKCS 11", &made[1], 0 } };
unsigned long C_GetFunctionList(struct list **out)
{
    shown.functions[3] = (void *)C_GetFunctionList;
    *out = &shown;
    return 0;
}
unsigned long C_GetInterface(const char *name, void *version, struct interface **out, unsigned long flags)
{
    int at = 0;
    ALL(FILL)
    for (int i = 0; i < 2; i++) {
        made[i].functions[3] = (void *)C_GetFunctionList;
        made[i].version[0] = 2;
        made[i].version[1] = 40;
    }
    *out = &faces[version != NULL];
    return 0;
}
#else
static void work(const struct list *list)
{
    for (int i = 0; i < 20; i++)
        ((unsigned long (*)(void *))list->functions[2])(NULL);
}
int main(int argc, char **argv)
{
    void *library = dlopen(argv[1], RTLD_NOW);
    if (!library)
        return 1;
    unsigned long (*lists)(struct list **) = dlsym(library, "C_GetFunctionList");
    unsigned long (*interfaces)(const char *, void *, struct interface **, unsigned long)
        = dlsym(library, "C_GetInterface");
    struct list *list;
    struct interface *interface;
    unsigned char version[2] = { 2, 40 };
    if (strstr(argv[3], "first")) {
        if (interfaces(NULL, NULL, &interface, 0))
            return 2;
        work(interface->list);
    }
    if (lists(&list))
        return 2;
    work(list);
    for (int child = 0; child < atoi(argv[2]); child++) {
        pid_t pid = fork();
        if (pid == 0) {
            if (interfaces(NULL, version, &interface, 0))
                _exit(1);
            work(interface->list);
            if (strstr(argv[3], "exec"))
                execl("/bin/true", "true", NULL);
            _exit(0);
        }
        int status;
        if (waitpid(pid, &status, 0) != pid || status)
            return 3;
    }
    return 0;
}
#endif
"#;

/// A forked child asks for the interface itself. The list that it got has no
/// hooks, and its work is missing. The report must not call the library covered
/// or its counts exact then, also when the program itself asked before, or the
/// child is another program by the end.
#[test]
#[ignore = "privileged: run-tree forked getter cell (root BPF capture, provider made by the cell)"]
fn privileged_run_tree_a_list_that_only_a_forked_child_got_is_told() {
    let dir = tempfile::tempdir().expect("cell dir");
    let program = build_c(dir.path(), "rt-forked-getter", FORKED_GETTER_C);
    let module = dir.path().join("provider.so");
    let status = Command::new("gcc")
        .args(["-O2", "-DLIBRARY", "-shared", "-fPIC", "-o"])
        .args([&module, &program.with_extension("c")])
        .status()
        .expect("execute gcc for the provider");
    assert!(status.success(), "the provider compiles");
    open_cell_dir(dir.path());
    for (children, how) in [(0, ""), (1, ""), (2, ""), (0, "first"), (1, "first"), (1, "exec")] {
        for mode in [None, Some("metrics")] {
            let (_outdir, out) = out_dir();
            let mode_args = mode.map(|mode| ["--mode", mode]);
            let status = Command::new(bin())
                .args(["run", "--pause", "auto"])
                .args(mode_args.iter().flatten())
                .args(["-o", out.to_str().expect("utf8 out"), "--"])
                .args([&program, &module])
                .arg(children.to_string())
                .arg(how)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .map(|child| GuardedChild { child }.wait_expect("run"))
                .expect("spawn run");
            let case = format!("{children} children {how}, mode {mode:?}");
            assert!(status.success(), "{case}: every program did its work");
            let profile = read_profile(&out);
            let calls = |name: &str| -> u64 {
                let rows = profile["functions"].as_array().expect("functions");
                let of_name = |row: &&serde_json::Value| {
                    let names = row["names"].as_array().expect("names");
                    names.iter().any(|it| it == name)
                };
                let counted = rows.iter().filter(of_name).map(|row| row["calls"].as_u64());
                counted.map(|calls| calls.expect("calls")).sum()
            };
            let made = 20 * (1 + children + u64::from(how == "first"));
            let observation = &profile["evidence"]["gap_classes"]["observation"];
            let asked = children > 0 || how == "first";
            if calls("C_GetInfo") == made && !(asked && mode.is_some()) {
                assert_eq!(observation["status"], "exact", "{case}: {observation}");
            } else {
                assert!(children > 0 || mode.is_some(), "{case}: nothing is missing");
                assert_ne!(verdict(&profile), "COMPLETE", "{case}");
                assert_ne!(observation["status"], "exact", "{case}: {observation}");
                let covered = r#""coverage":"absent_covered""#;
                assert!(!profile.to_string().contains(covered), "{case}: {profile}");
            }
        }
    }
}
