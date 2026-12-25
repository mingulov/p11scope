/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> */
/* The program of one "container" for scripts/ci/shared-image-file.py. It takes
 * one step per line on stdin and answers each with one line on stdout, so the
 * driver decides what happens before what, and the calls are counted here.
 *
 *   load              dlopen the provider and initialize it
 *   info THREADS N    THREADS new threads, each calls C_GetInfo N times
 *   key N             N encryptions (C_EncryptInit + C_Encrypt) with one AES key
 *   quit              exit without a further call
 *
 * Built with -std=gnu17: call_t takes any arguments. */
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

typedef unsigned long ulong_t;
struct mechanism {
    ulong_t type;
    void *parameter;
    ulong_t length;
};
struct attribute {
    ulong_t type;
    void *value;
    ulong_t length;
};
typedef ulong_t (*call_t)();

static void *provider;
static call_t get_info;
static long per_thread;

static call_t need(const char *name)
{
    call_t symbol = (call_t)dlsym(provider, name);
    if (!symbol) {
        printf("no %s\n", name);
        _exit(3);
    }
    return symbol;
}

static void check(const char *what, ulong_t rv)
{
    if (rv) {
        printf("%s failed: 0x%lx\n", what, rv);
        _exit(3);
    }
}

static void *infos(void *unused)
{
    unsigned char info[256];
    (void)unused;
    for (long i = 0; i < per_thread; i++)
        check("C_GetInfo", get_info(info));
    return NULL;
}

static void encrypt(long count)
{
    static ulong_t session, key;
    unsigned char block[16] = {0}, out[32];
    if (!session) {
        ulong_t slots[8], found = 8, length = 32;
        unsigned char yes = 1;
        struct mechanism generate = {0x1080, NULL, 0};
        struct attribute template[] = {{0x161, &length, sizeof length}, {0x104, &yes, 1}};
        check("C_GetSlotList", need("C_GetSlotList")(1, slots, &found));
        check("C_OpenSession", need("C_OpenSession")(slots[0], 6UL, NULL, NULL, &session));
        check("C_Login", need("C_Login")(session, 1UL, "1234", 4UL));
        check("C_GenerateKey", need("C_GenerateKey")(session, &generate, template, 2UL, &key));
    }
    for (long i = 0; i < count; i++) {
        struct mechanism ecb = {0x1081, NULL, 0};
        ulong_t length = sizeof out;
        check("C_EncryptInit", need("C_EncryptInit")(session, &ecb, key));
        check("C_Encrypt", need("C_Encrypt")(session, block, 16UL, out, &length));
    }
}

int main(int argc, char **argv)
{
    char line[128];
    long threads, count;
    if (argc != 2)
        return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("pid %d\n", (int)getpid());
    while (fgets(line, sizeof line, stdin)) {
        if (!strcmp(line, "load\n")) {
            provider = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
            if (!provider) {
                printf("%s\n", dlerror());
                return 3;
            }
            get_info = need("C_GetInfo");
            check("C_Initialize", need("C_Initialize")(NULL));
            printf("loaded\n");
        } else if (sscanf(line, "info %ld %ld", &threads, &count) == 2) {
            pthread_t thread;
            per_thread = count;
            /* A second hook on the file counts the first call of every thread
             * again, and shows its later calls as calls inside a call. */
            for (long i = 0; i < threads; i++) {
                if (pthread_create(&thread, NULL, infos, NULL) || pthread_join(thread, NULL))
                    return 3;
            }
            printf("made %ld\n", threads * count);
        } else if (sscanf(line, "key %ld", &count) == 1) {
            encrypt(count);
            printf("made %ld\n", count);
        } else {
            break;
        }
    }
    _exit(0);
}
