/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov
 *
 * A PKCS#11 program that knows what it called.
 *   program MODULE ENTRY LOAD_DELAY_MS LIFE_MS ITERATIONS LEDGER [NSS_PARAMS]
 * It loads MODULE after LOAD_DELAY_MS, gets the function table through ENTRY
 * (C_GetFunctionList, C_GetInterface, C_GetInterfaceList or
 * NSC_GetFunctionList), calls C_Initialize, ITERATIONS times C_GetInfo and
 * C_GetSlotList, then C_Finalize, all through the table, writes LEDGER and
 * lives until LIFE_MS after its start.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef unsigned long ck_ulong;
typedef ck_ulong (*ck_fn)(void);
struct version { unsigned char major, minor; };
struct table { struct version version; ck_fn entry[68]; };
struct interface { const char *name; struct table *table; ck_ulong flags; };
/* C_Initialize's argument with the field that NSS adds before pReserved. */
struct init_args { void *locks[4]; ck_ulong flags; const char *params; void *reserved; };

enum { INITIALIZE = 0, FINALIZE = 1, GET_INFO = 2, GET_SLOT_LIST = 4 };

static long long now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

static void sleep_until(long long when)
{
    long long left = when - now_ms();
    if (left > 0) {
        struct timespec t = { left / 1000, (left % 1000) * 1000000 };
        nanosleep(&t, NULL);
    }
}

#define CHECK(what, call) do { ck_ulong rv = (call); if (rv != 0) { \
    fprintf(stderr, "program: %s: 0x%lx\n", what, rv); return 3; } } while (0)

int main(int argc, char **argv)
{
    long long start = now_ms();
    if (argc < 7 || argc > 8) {
        fprintf(stderr, "usage: %s MODULE ENTRY DELAY_MS LIFE_MS N LEDGER [PARAMS]\n", argv[0]);
        return 2;
    }
    const char *entry = argv[2];
    long delay = atol(argv[3]), life = atol(argv[4]), rounds = atol(argv[5]);
    sleep_until(start + delay);
    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "program: %s\n", dlerror());
        return 3;
    }
    void *symbol = dlsym(handle, entry);
    if (!symbol) {
        fprintf(stderr, "program: no %s\n", entry);
        return 3;
    }
    struct table *table = NULL;
    if (strcmp(entry, "C_GetInterface") == 0) {
        struct interface *found = NULL;
        ck_ulong (*get)(const char *, struct version *, struct interface **, ck_ulong) = symbol;
        CHECK(entry, get(NULL, NULL, &found, 0));
        table = found->table;
    } else if (strcmp(entry, "C_GetInterfaceList") == 0) {
        struct interface list[16];
        ck_ulong count = 16;
        ck_ulong (*get)(struct interface *, ck_ulong *) = symbol;
        CHECK(entry, get(list, &count));
        table = list[0].table;
    } else {
        ck_ulong (*get)(struct table **) = symbol;
        CHECK(entry, get(&table));
    }
    struct init_args args = { { 0 }, 2 /* CKF_OS_LOCKING_OK */, 0, 0 };
    if (argc == 8)
        args.params = argv[7];
    CHECK("C_Initialize", ((ck_ulong (*)(void *))table->entry[INITIALIZE])(&args));
    for (long i = 0; i < rounds; i++) {
        unsigned char info[256];
        ck_ulong count = 0;
        CHECK("C_GetInfo", ((ck_ulong (*)(void *))table->entry[GET_INFO])(info));
        CHECK("C_GetSlotList", ((ck_ulong (*)(unsigned char, ck_ulong *, ck_ulong *))
                                table->entry[GET_SLOT_LIST])(0, NULL, &count));
    }
    CHECK("C_Finalize", ((ck_ulong (*)(void *))table->entry[FINALIZE])(NULL));
    FILE *ledger = fopen(argv[6], "w");
    if (!ledger) {
        perror("program: ledger");
        return 3;
    }
    fprintf(ledger, "LEDGER %s=1 C_Initialize=1 C_GetInfo=%ld C_GetSlotList=%ld C_Finalize=1\n",
            entry, rounds, rounds);
    fclose(ledger);
    sleep_until(start + life);
    return 0;
}
