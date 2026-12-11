/* Heap sort over parallel arrays and the A-Z title order (see list_sort.h). */
#include "list_sort.h"

static void sift_down(uint16_t root, uint16_t n, list_cmp_fn cmp, list_swap_fn swap, void *ctx)
{
  for (;;) {
    uint32_t child = 2u * (uint32_t)root + 1u;
    if (child >= n) return;
    if (child + 1u < n && cmp(ctx, (uint16_t)child, (uint16_t)(child + 1u)) < 0) child++;
    if (cmp(ctx, root, (uint16_t)child) >= 0) return;
    swap(ctx, root, (uint16_t)child);
    root = (uint16_t)child;
  }
}

void list_sort(uint16_t n, list_cmp_fn cmp, list_swap_fn swap, void *ctx)
{
  if (n < 2u) return;
  for (uint16_t i = (uint16_t)(n / 2u); i-- > 0u;) sift_down(i, n, cmp, swap, ctx);
  for (uint16_t end = (uint16_t)(n - 1u); end > 0u; end--) {
    swap(ctx, 0, end);
    sift_down(0, end, cmp, swap, ctx);
  }
}

static unsigned fold(unsigned char c)
{
  return (c >= 'A' && c <= 'Z') ? (unsigned)(c + 32u) : c;
}

int list_title_cmp(const char *a, const char *b)
{
  const unsigned char *x = (const unsigned char *)a, *y = (const unsigned char *)b;
  for (;; x++, y++) {
    unsigned cx = fold(*x), cy = fold(*y);
    if (cx != cy || cx == 0u) return (int)cx - (int)cy;
  }
}
