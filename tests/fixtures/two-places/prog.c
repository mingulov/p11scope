/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov */
// Calls C_GetInfo and C_GetSlotList ten times through the table and ten times
// by their exported names: 43 calls with C_GetFunctionList, C_Initialize and
// C_Finalize. Waits argv[2] seconds before it loads the library.
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
typedef unsigned long V;
struct table { unsigned char version[8]; V (*f[68])(void *, ...); };
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    sleep(atoi(argv[2]));
    void *library = dlopen(argv[1], RTLD_NOW);
    if (!library) { puts(dlerror()); return 1; }
    struct table *table;
    V count;
    char info[256];
    ((V (*)(struct table **))dlsym(library, "C_GetFunctionList"))(&table);
    sleep(4);
    V (*get_info)(void *) = dlsym(library, "C_GetInfo");
    V (*slots)(int, void *, V *) = dlsym(library, "C_GetSlotList");
    table->f[0](0);
    for (int i = 0; i < 10; i++) {
        table->f[2](info);
        get_info(info);
        table->f[4](0, 0, &count);
        slots(0, 0, &count);
    }
    table->f[1](0);
    sleep(3);
    return 0;
}
