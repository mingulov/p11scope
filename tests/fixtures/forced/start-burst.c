/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> */
/* start-burst PROGRAM MILLISECONDS PAUSE_US CPU PRIORITY: start PROGRAM
 * again and again, pinned to CPU. With a real-time PRIORITY above 0 each wake
 * interrupts a program start of the others on that CPU, which is how a hook
 * on a program start gets entered twice, and skipped. */
#define _GNU_SOURCE
#include <sched.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <time.h>
extern char **environ;

static long long now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

int main(int argc, char **argv)
{
    if (argc != 6) {
        fprintf(stderr, "usage: start-burst PROGRAM MILLISECONDS PAUSE_US CPU PRIORITY\n");
        return 2;
    }
    char *child[] = {argv[1], 0};
    long long end = now() + atoll(argv[2]) * 1000000LL;
    struct timespec pause = {0, atol(argv[3]) * 1000};
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(atoi(argv[4]), &set);
    if (sched_setaffinity(0, sizeof set, &set))
        perror("start-burst: affinity");
    struct sched_param priority = {atoi(argv[5])};
    if (priority.sched_priority > 0 && sched_setscheduler(0, SCHED_FIFO, &priority))
        perror("start-burst: priority");
    while (now() < end) {
        pid_t pid;
        if (!posix_spawn(&pid, argv[1], 0, 0, child, environ))
            waitpid(pid, 0, 0);
        clock_nanosleep(CLOCK_MONOTONIC, 0, &pause, 0);
    }
    return 0;
}
