/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov */
/* A constant PKCS#11 function table, linked so that it lies in the executable
 * mapping. As a program it says "ready" and waits for the end of its input,
 * after loading the library that its argument names. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>

__attribute__((noipa, visibility("hidden"))) unsigned long answer(void) { return 0x54; }

/* Version 2.40 and its 68 functions. The words are written in assembly, because
 * a compiler that makes position-independent code puts them into writable data. */
extern const unsigned char table[] __attribute__((visibility("hidden")));
__asm__(".pushsection .rodata\n.balign 8\n.hidden table\ntable:\n"
        ".quad 0x2802\n.rept 68\n.quad answer\n.endr\n.popsection\n");

unsigned long C_GetFunctionList(const void **list) {
  *list = table;
  return 0;
}

int main(int count, char **names) {
  if (count > 1 && !dlopen(names[1], RTLD_NOW)) {
    puts(dlerror());
    return 1;
  }
  puts("ready");
  fflush(stdout);
  char byte;
  return (int)read(0, &byte, 1);
}
