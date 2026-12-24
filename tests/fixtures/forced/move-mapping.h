/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> */
/* move-mapping: a thread that keeps changing where one page of a file is
 * mapped, never twice at the same address, so that no two readings of the
 * process's maps agree. It knows nothing of what the file is. When it stops
 * it prints "moved-until <CLOCK_MONOTONIC ns>". Include once; needs
 * _GNU_SOURCE and -pthread. */
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

struct move_mapping {
    const char *path;
    long ms;
    pthread_t thread;
};

static long long move_mapping_now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

static void *move_mapping_run(void *argument)
{
    struct move_mapping *mover = argument;
    size_t span = (size_t)1 << 36, at = 0;
    long long end = move_mapping_now() + mover->ms * 1000000LL;
    int fd = open(mover->path, O_RDONLY);
    char *room = mmap(0, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    void *old = 0;
    if (fd < 0 || room == MAP_FAILED) {
        perror("move-mapping");
        exit(3);
    }
    munmap(room, span);
    while (move_mapping_now() < end) {
        void *page = mmap(room + at, 4096, PROT_READ, MAP_PRIVATE | MAP_FIXED_NOREPLACE, fd, 0);
        if (page == MAP_FAILED) {
            perror("move-mapping");
            exit(3);
        }
        if (old)
            munmap(old, 4096);
        old = page;
        at = (at + 8192) % span;
        sched_yield();
    }
    if (old)
        munmap(old, 4096);
    close(fd);
    printf("moved-until %lld\n", move_mapping_now());
    fflush(stdout);
    return 0;
}

static void move_mapping_start(struct move_mapping *mover, const char *path, long ms)
{
    mover->path = path;
    mover->ms = ms;
    if (pthread_create(&mover->thread, 0, move_mapping_run, mover)) {
        perror("move-mapping");
        exit(3);
    }
    usleep(2000);
}
