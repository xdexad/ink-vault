/* Ordering of the entry list: an in-place heap sort over caller-owned parallel arrays (no extra RAM,
 * O(n log n) swaps) and the title comparison for the A-Z order. Hardware-independent: tested on the host. */
#ifndef LIST_SORT_H
#define LIST_SORT_H

#include <stdint.h>

/* < 0, 0, > 0 as element a sorts before, with, after element b. */
typedef int (*list_cmp_fn)(void *ctx, uint16_t a, uint16_t b);
typedef void (*list_swap_fn)(void *ctx, uint16_t a, uint16_t b);

void list_sort(uint16_t n, list_cmp_fn cmp, list_swap_fn swap, void *ctx);

/* ASCII case-insensitive comparison; bytes >= 0x80 (UTF-8) sort after the letters, by value. */
int list_title_cmp(const char *a, const char *b);

#endif /* LIST_SORT_H */
