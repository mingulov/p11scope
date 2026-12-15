/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static unsigned ready;
static unsigned released;
#define MAX_WORKERS 129
static unsigned tids[MAX_WORKERS];

typedef unsigned long (*callback)(void *);
struct table { unsigned char version[2]; callback functions[68]; };

__attribute__((visibility("default"), noinline))
unsigned long C_Initialize(void *unused) {
    (void)unused;
    return 0;
}

static struct table sparse = {{3, 2}, {[0] = C_Initialize}};

__attribute__((visibility("default"), noinline))
unsigned long C_GetFunctionList(struct table **out) {
    if (!out) return 7;
    *out = &sparse;
    return 0;
}

static void *worker(void *argument) {
    unsigned index = *(unsigned *)argument;
    if (pthread_mutex_lock(&gate)) _exit(10);
    tids[index] = (unsigned)syscall(SYS_gettid);
    ready++;
    if (pthread_cond_broadcast(&changed)) _exit(11);
    while (!released)
        if (pthread_cond_wait(&changed, &gate)) _exit(12);
    if (pthread_mutex_unlock(&gate)) _exit(13);
    for (;;) {
        char command;
        if (read(STDIN_FILENO, &command, 1) != 1) _exit(14);
        if (command == 'c') {
            struct table *table = NULL;
            if (C_GetFunctionList(&table) || !table || table->version[0] != 3 ||
                table->version[1] != 2 || !table->functions[0]) _exit(15);
            for (unsigned slot = 1; slot < 68; slot++)
                if (table->functions[slot]) _exit(16);
            for (unsigned call = 0; call < 3; call++)
                if (table->functions[0](NULL)) _exit(17);
            printf("CALLS tid=%u total=3\n", tids[index]);
            if (fflush(stdout)) _exit(18);
        } else if (command == 'x') {
            execl("/bin/sleep", "sleep", "30", (char *)NULL);
            _exit(25);
        } else if (command == 'e') {
            printf("EXIT tid=%u\n", tids[index]);
            if (fflush(stdout)) _exit(23);
            (void)syscall(SYS_exit, 0);
            _exit(24);
        } else {
            _exit(19);
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    unsigned count = (unsigned)strtoul(argv[1], NULL, 10);
    if (count > MAX_WORKERS) return 3;
    pthread_t threads[MAX_WORKERS];
    unsigned indices[MAX_WORKERS];
    pthread_attr_t attributes;
    if (pthread_attr_init(&attributes)) return 26;
    /* The small-stack request must clear the host PTHREAD_STACK_MIN
       (128 KiB on aarch64 glibc, 16 KiB on x86-64): */
    if (count > 2 && pthread_attr_setstacksize(&attributes,
            64 * 1024 < (size_t)PTHREAD_STACK_MIN ? (size_t)PTHREAD_STACK_MIN
                                                 : (size_t)(64 * 1024))) return 27;
    for (unsigned index = 0; index < count; index++) {
        indices[index] = index;
        if (pthread_create(&threads[index], &attributes, worker, &indices[index])) return 4;
    }
    if (pthread_attr_destroy(&attributes)) return 28;
    if (pthread_mutex_lock(&gate)) return 5;
    while (ready != count)
        if (pthread_cond_wait(&changed, &gate)) return 6;
    printf("READY tgid=%u count=%u", (unsigned)getpid(), count);
    for (unsigned index = 0; index < (count < 2 ? 2 : count); index++)
        printf(" tid%u=%u", index, tids[index]);
    printf(" table=%p callback=%p\n", (void *)&sparse, (void *)C_Initialize);
    if (fflush(stdout)) return 7;
    if (pthread_mutex_unlock(&gate)) return 8;
    char command;
    if (read(STDIN_FILENO, &command, 1) != 1 || command != 'l') return 9;
    if (pthread_mutex_lock(&gate)) return 20;
    released = 1;
    if (pthread_cond_broadcast(&changed)) return 21;
    if (pthread_mutex_unlock(&gate)) return 22;
    if (count) pthread_exit(NULL);
    return 0;
}
