/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov */
/* instance-sharers PROVIDER CPU COUNT: commands on stdin, one line for each.
 *   c  call C_GetSlotInfo(0x71000001)          -> CALLED
 *   s  start COUNT processes in this memory;
 *      number N calls C_GetSlotInfo(0x74000000 + N) -> SHARERS COUNT
 * No sharer has this process for its parent when it calls: an even one is made
 * as a sibling, an odd one by a helper that has ended. In every second pair a
 * thread makes the call after the first thread of its process has ended. Each
 * start is a real-time wake on CPU, so it interrupts whatever runs there. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <linux/futex.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static unsigned long (*call)(unsigned long, void *);
static unsigned long tag;
static char sharer_stack[65536] __attribute__((aligned(16)));
static char helper_stack[65536] __attribute__((aligned(16)));
static char thread_stack[65536] __attribute__((aligned(16)));
static pid_t helper;
static int with_thread;
/* Cleared by the kernel when the sharer and when its first thread ends. */
static int alive;
static int first_alive;

static void die(const char *what)
{
    printf("FAIL %s\n", what);
    fflush(stdout);
    _exit(1);
}

static void pause_us(long us)
{
    struct timespec t = { 0, us * 1000 };
    nanosleep(&t, 0);
}

static int call_and_end(void *unused)
{
    char info[256];

    (void)unused;
    while (with_thread && __atomic_load_n(&first_alive, __ATOMIC_ACQUIRE))
        pause_us(20);
    /* Let the interrupted storage call end, so that this call gets storage. */
    pause_us(300);
    return call(tag, info) != 3;
}

static int sharer(void *unused)
{
    while (helper && getppid() == helper)
        pause_us(20);
    if (!with_thread)
        return call_and_end(unused);
    if (clone(call_and_end, thread_stack + sizeof thread_stack,
              CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
                  CLONE_CHILD_CLEARTID,
              0, 0, 0, &alive) < 0)
        die("thread");
    return 0;
}

static int start(int flags)
{
    alive = first_alive = 1;
    return clone(sharer, sharer_stack + sizeof sharer_stack,
                 CLONE_VM | CLONE_CHILD_CLEARTID | flags, 0, 0, 0,
                 with_thread ? &first_alive : &alive);
}

static int start_and_end(void *unused)
{
    (void)unused;
    helper = getpid();
    return start(0) < 0;
}

static void sharers(int cpu, int count)
{
    struct sched_param realtime = { .sched_priority = 1 }, usual = { 0 };
    cpu_set_t set;

    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof set, &set) || sched_setscheduler(0, SCHED_FIFO, &realtime))
        die("real-time priority");
    for (int number = 0; number < count; number++) {
        int status = 0;

        tag = 0x74000000UL + (unsigned long)number;
        helper = 0;
        with_thread = number / 2 % 2;
        pause_us(200 + number % 37);
        if (number % 2 == 0) {
            if (start(CLONE_PARENT) < 0)
                die("sibling");
        } else {
            pid_t pid = clone(start_and_end, helper_stack + sizeof helper_stack,
                              CLONE_VM | SIGCHLD, 0);
            if (pid < 0 || waitpid(pid, &status, 0) != pid || status)
                die("helper");
        }
        for (int seen; (seen = __atomic_load_n(&alive, __ATOMIC_ACQUIRE)) != 0;)
            syscall(SYS_futex, &alive, FUTEX_WAIT, seen, 0, 0, 0);
    }
    if (sched_setscheduler(0, SCHED_OTHER, &usual))
        die("usual priority");
    printf("SHARERS %d\n", count);
}

int main(int argc, char **argv)
{
    void *provider = argc == 4 ? dlopen(argv[1], RTLD_NOW) : 0;
    char info[256];

    if (!provider)
        die("usage or dlopen");
    *(void **)&call = dlsym(provider, "C_GetSlotInfo");
    if (!call)
        die("dlsym");
    puts("READY");
    fflush(stdout);
    for (int command; (command = getchar()) != EOF;) {
        if (command == 'c')
            puts(call(0x71000001UL, info) == 3 ? "CALLED" : "FAIL call");
        else if (command == 's')
            sharers(atoi(argv[2]), atoi(argv[3]));
        else
            die("command");
        fflush(stdout);
    }
    return 0;
}
