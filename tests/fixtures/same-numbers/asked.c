/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov */
// A library that builds its function list only when it is asked for it and
// gives its functions no names in the file: until the call, there is nothing
// an observer could hook.
#include <stdlib.h>

typedef unsigned long U;
typedef struct { unsigned char major, minor; void *fn[68]; } LIST;

static volatile int sink;
#define G(n) static U __attribute__((noinline)) f##n(void) { sink += n; return 0; }
#define ROW(n) G(n##0) G(n##1) G(n##2) G(n##3) G(n##4) G(n##5) G(n##6) G(n##7) \
  G(n##8) G(n##9)
G(0) G(1) G(2) G(4) G(5) G(6) G(7) G(8) G(9)
ROW(1) ROW(2) ROW(3) ROW(4) ROW(5) G(60) G(61) G(62) G(63) G(64) G(65) G(66)
G(67)

__attribute__((visibility("default"))) U C_GetFunctionList(LIST **out) {
  LIST *list = calloc(1, sizeof *list);
  if (!list) return 5;
  list->major = 2;
  list->minor = 40;
#define P(n) list->fn[n] = (void *)f##n;
#define SET(n) P(n##0) P(n##1) P(n##2) P(n##3) P(n##4) P(n##5) P(n##6) P(n##7) \
  P(n##8) P(n##9)
  P(0) P(1) P(2) P(4) P(5) P(6) P(7) P(8) P(9)
  SET(1) SET(2) SET(3) SET(4) SET(5) P(60) P(61) P(62) P(63) P(64) P(65)
  P(66) P(67)
  list->fn[3] = (void *)C_GetFunctionList;
  *out = list;
  return 0;
}
