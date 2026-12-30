/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov */
/* The PKCS#11 program of the forced-fault cells.
 *
 *   client MODULE info|sign CALLS PERIOD_US GATE [MOVE_MS]
 *   client MODULE ending CALLS PERIOD_US GATE BURST [STAY]
 *   client MODULE until CALLS PERIOD_US GATE END
 *
 * Loads MODULE, initializes it, prints "ready", waits until the file GATE
 * exists ("-": no wait), then CALLS times C_GetInfo, or C_SignInit and
 * C_Sign, one round each PERIOD_US, then C_Finalize. "made N" counts what
 * it called after "ready". With MOVE_MS it keeps moving a mapping of MODULE
 * that long, from before MODULE is loaded. "ending" calls C_GetInfo like
 * "info", then BURST more times without a pause, and ends; with STAY only
 * when that file exists. "until" calls like "info", CALLS times at least and
 * then until END exists. */
#define _GNU_SOURCE
#include "move-mapping.h"
#include <dlfcn.h>
#include <stddef.h>
#include <string.h>

#include "pkcs11-types.h"

struct list_head { unsigned char major, minor; void *functions[68]; };

int main(int argc, char **argv)
{
    struct move_mapping mover;
    if (argc < 6 || argc > 8) {
        fprintf(stderr, "usage: client MODULE info|sign|ending|until CALLS PERIOD_US GATE [MOVE_MS|BURST [STAY]|END]\n");
        return 2;
    }
    const char *module = argv[1], *gate = argv[5];
    int sign = strcmp(argv[2], "sign") == 0;
    long calls = atol(argv[3]), period = atol(argv[4]);
    int ending = strcmp(argv[2], "ending") == 0;
    long burst = ending && argc >= 7 ? atol(argv[6]) : 0;
    const char *end = strcmp(argv[2], "until") == 0 && argc == 7 ? argv[6] : 0;
    int moving = !ending && !end && argc >= 7;
    if (moving)
        move_mapping_start(&mover, module, atol(argv[6]));
    void *handle = dlopen(module, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "dlopen: %s\n", dlerror());
        return 1;
    }
    CK_RV (*get_list)(void **) = (CK_RV (*)(void **))dlsym(handle, "C_GetFunctionList");
    void *list = 0;
    if (!get_list || get_list(&list) || !list)
        return 1;
    void **f = (void **)((char *)list + offsetof(struct list_head, functions));
    if (((CK_RV (*)(void *))f[0])(0))
        return 1;
    CK_ULONG session = 0;
    if (sign && ((CK_RV (*)(CK_ULONG, CK_ULONG, void *, void *, CK_ULONG *))f[12])(0, 6, 0, 0, &session))
        return 1;
    printf("ready %d\n", (int)getpid());
    fflush(stdout);
    if (strcmp(gate, "-") != 0)
        while (access(gate, F_OK) != 0)
            usleep(5000);
    unsigned long made = 0, failed = 0;
    CK_MECHANISM mechanism = {0x251 /* CKM_SHA256_HMAC */, 0, 0};
    unsigned char data[32] = {0}, out[256];
    for (long i = 0; i < calls || (end && access(end, F_OK) != 0); i++) {
        if (sign) {
            CK_ULONG length = sizeof out;
            failed += ((CK_RV (*)(CK_ULONG, CK_MECHANISM *, CK_ULONG))f[42])(session, &mechanism, 1) != 0;
            failed += ((CK_RV (*)(CK_ULONG, unsigned char *, CK_ULONG, unsigned char *, CK_ULONG *))f[43])(
                          session, data, sizeof data, out, &length) != 0;
            made += 2;
        } else {
            unsigned char info[256];
            failed += ((CK_RV (*)(void *))f[2])(info) != 0;
            made += 1;
        }
        if (period > 0)
            usleep(period);
    }
    for (long i = 0; i < burst; i++) {
        unsigned char info[256];
        failed += ((CK_RV (*)(void *))f[2])(info) != 0;
        made += 1;
    }
    failed += ((CK_RV (*)(void *))f[1])(0) != 0;
    made += 1;
    printf("made %lu\n", made);
    fflush(stdout);
    if (ending && argc == 8)
        while (access(argv[7], F_OK) != 0)
            usleep(5000);
    if (moving)
        pthread_join(mover.thread, 0);
    return failed ? 1 : 0;
}
