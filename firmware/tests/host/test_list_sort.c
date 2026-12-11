/* Host tests for the entry list order (app/ui/list_sort.c). */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "list_sort.h"

static int failures;
#define CHECK(c)                                                         \
  do {                                                                   \
    if (!(c)) {                                                          \
      printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                \
      failures++;                                                        \
    }                                                                    \
  } while (0)

#define N_MAX 446u
static char title[N_MAX][21];
static uint16_t id[N_MAX];

static int cmp(void *ctx, uint16_t a, uint16_t b)
{
  (void)ctx;
  int c = list_title_cmp(title[a], title[b]);
  return c != 0 ? c : (int)id[a] - (int)id[b];
}

static void swap(void *ctx, uint16_t a, uint16_t b)
{
  (void)ctx;
  char t[21];
  memcpy(t, title[a], sizeof(t));
  memcpy(title[a], title[b], sizeof(t));
  memcpy(title[b], t, sizeof(t));
  uint16_t x = id[a]; id[a] = id[b]; id[b] = x;
}

static void fill(uint16_t n, unsigned seed)
{
  srand(seed);
  static const char alpha[] = "aAbBcCzZ09 -._\xc3\xa9";
  for (uint16_t i = 0; i < n; i++) {
    unsigned len = (unsigned)(rand() % 6);           /* short titles: many ties and prefixes */
    for (unsigned k = 0; k < len; k++) title[i][k] = alpha[rand() % (int)(sizeof(alpha) - 1u)];
    title[i][len] = '\0';
    id[i] = (uint16_t)(i + 1u);
  }
}

int main(void)
{
  CHECK(list_title_cmp("apple", "Banana") < 0);
  CHECK(list_title_cmp("Northwind", "northwind") == 0);
  CHECK(list_title_cmp("Git", "GitHub") < 0);
  CHECK(list_title_cmp("zeta", "\xc3\xa9t\xc3\xa9") < 0);     /* UTF-8 after the letters */
  CHECK(list_title_cmp("", "a") < 0 && list_title_cmp("a", "") > 0 && list_title_cmp("", "") == 0);

  static const uint16_t sizes[] = { 0, 1, 2, 3, 7, 16, 127, 128, 255, 446 };
  for (unsigned s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
    for (unsigned seed = 1; seed <= 20; seed++) {
      uint16_t n = sizes[s];
      fill(n, seed);
      unsigned sum = 0;
      for (uint16_t i = 0; i < n; i++) sum += id[i];
      list_sort(n, cmp, swap, NULL);
      unsigned sum2 = 0;
      bool seen[N_MAX + 1] = { false };
      for (uint16_t i = 0; i < n; i++) {
        sum2 += id[i];
        CHECK(!seen[id[i]]);
        seen[id[i]] = true;
        if (i > 0u) CHECK(cmp(NULL, (uint16_t)(i - 1u), i) < 0);   /* strictly ordered: ids break ties */
      }
      CHECK(sum == sum2);
    }
  }
  /* already sorted and reversed input */
  for (uint16_t i = 0; i < N_MAX; i++) { snprintf(title[i], sizeof(title[i]), "t%04u", (unsigned)i); id[i] = (uint16_t)(i + 1u); }
  list_sort(N_MAX, cmp, swap, NULL);
  for (uint16_t i = 1; i < N_MAX; i++) CHECK(cmp(NULL, (uint16_t)(i - 1u), i) < 0);
  for (uint16_t i = 0; i < N_MAX; i++) { snprintf(title[i], sizeof(title[i]), "t%04u", (unsigned)(N_MAX - i)); id[i] = (uint16_t)(i + 1u); }
  list_sort(N_MAX, cmp, swap, NULL);
  for (uint16_t i = 1; i < N_MAX; i++) CHECK(cmp(NULL, (uint16_t)(i - 1u), i) < 0);

  printf(failures ? "FAILED (%d failures)\n" : "OK (%d failures)\n", failures);
  return failures ? 1 : 0;
}
